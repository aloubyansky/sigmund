package dev.cyberstamp.sigmund.resolver;

import static java.util.Objects.requireNonNull;

import dev.cyberstamp.sigmund.core.ArtifactCoords;
import dev.cyberstamp.sigmund.core.ArtifactOutcome;
import dev.cyberstamp.sigmund.core.ArtifactResult;
import dev.cyberstamp.sigmund.core.ConfigLoader;
import dev.cyberstamp.sigmund.core.EnforcementAction;
import dev.cyberstamp.sigmund.core.Evidence;
import dev.cyberstamp.sigmund.core.EvidenceWithoutClaims;
import dev.cyberstamp.sigmund.core.MatchedRule;
import dev.cyberstamp.sigmund.core.PolicyConfigException;
import dev.cyberstamp.sigmund.core.RulePolicy;
import dev.cyberstamp.sigmund.core.Sigmund;
import dev.cyberstamp.sigmund.core.SigmundConfig;
import dev.cyberstamp.sigmund.core.TrustPolicy;
import dev.cyberstamp.sigmund.core.TrustVerifier;
import dev.cyberstamp.sigmund.core.VerificationReport;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import org.apache.maven.execution.MavenSession;
import org.eclipse.aether.RepositorySystemSession;
import org.eclipse.aether.artifact.Artifact;
import org.eclipse.aether.repository.RemoteRepository;
import org.eclipse.aether.util.ConfigUtils;
import org.eclipse.aether.util.artifact.SubArtifact;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Sigmund verification for one {@link RepositorySystemSession}: the configuration, the compiled trust policy and
 * the tools, built once per session and closed when the session ends.
 *
 * <p>
 * The configuration is the file named by {@link SigmundConfigurationKeys#CONFIG_PROP_CONFIG} or, when unset, the
 * {@code sigmund.yaml} in the build's root directory, else the user's {@code ~/.config/sigmund/sigmund.yaml}. A
 * configuration that cannot be loaded or compiled fails the session rather than disabling verification. When no
 * file is found, or the file has no {@code rules}, there is no policy: only a {@link ArtifactOutcome#FAILED}
 * artifact blocks, and a warning says so.
 *
 * <p>
 * Shared by the repository connector, which verifies downloads, and the artifact resolver post-processor, which
 * verifies artifacts served from the local repository: both ask {@link #check} with the signature files they
 * obtained their own way. A file that passed is not checked again in the session. When the session ends, what it
 * verified is logged as a summary ({@link #summary()}) before the tools are closed.
 */
public final class SigmundSessionVerifier implements AutoCloseable {

    private static final Logger LOGGER = LoggerFactory.getLogger(SigmundSessionVerifier.class);
    private static final String SESSION_KEY = SigmundSessionVerifier.class.getName();

    private static final Object OFF = new Object();

    private final Sigmund sigmund;
    private final TrustPolicy policy;
    private final VerificationMode mode;
    private final TrustVerifier verifier;
    private final Set<Path> passed = ConcurrentHashMap.newKeySet();
    private final SessionSummary summary = new SessionSummary();

    private SigmundSessionVerifier(SigmundConfig config, VerificationMode mode) {
        this.mode = mode;
        this.policy = RulePolicy.compile(config.trustPolicySpec(), config.signers());
        this.sigmund = Sigmund.builder().config(config).build();
        this.verifier = verifierClosingOnFailure(sigmund, policy);
    }

    private static TrustVerifier verifierClosingOnFailure(Sigmund sigmund, TrustPolicy policy) {
        try {
            return sigmund.verifier(policy);
        } catch (RuntimeException e) {
            try {
                sigmund.close();
            } catch (RuntimeException closing) {
                e.addSuppressed(closing);
            }
            throw e;
        }
    }

    /**
     * Returns the verifier of the session, creating it on first use and closing it when the session ends, or
     * {@code null} when the session does not verify.
     *
     * <p>
     * The mode is {@link SigmundConfigurationKeys#CONFIG_PROP_VERIFY}, {@code enforce} when unset. Without a
     * {@code sigmund.yaml}, or with one that has no {@code rules}, there is no policy to enforce, and the session
     * observes as Sigmund does without a policy: every outcome is reported and only {@code FAILED} blocks.
     *
     * @param session the session, whose config properties may set the mode and name the configuration file
     * @param rootDirectory the build's root directory, searched for {@code sigmund.yaml} when no file is named;
     *        asked only when the session's verification is first set up
     * @return the session's verifier, or {@code null} when verification is off
     * @throws PolicyConfigException if the configuration cannot be loaded or compiled
     * @throws IllegalArgumentException if the mode names no {@link VerificationMode}
     */
    public static SigmundSessionVerifier get(RepositorySystemSession session, Supplier<Path> rootDirectory) {
        Object verification = session.getData().computeIfAbsent(SESSION_KEY, () -> open(session, rootDirectory));
        return verification instanceof SigmundSessionVerifier verifier ? verifier : null;
    }

    private static Object open(RepositorySystemSession session, Supplier<Path> rootDirectory) {
        VerificationMode mode = mode(session);
        if (mode == VerificationMode.OFF) {
            LOGGER.info("Sigmund verification is off ({}=off)", SigmundConfigurationKeys.CONFIG_PROP_VERIFY);
            return OFF;
        }
        Path root = rootDirectory.get();
        SigmundSessionVerifier created = new SigmundSessionVerifier(loadConfig(locate(session, root), root), mode);
        if (mode == VerificationMode.OBSERVE) {
            LOGGER.info("Sigmund observes: every artifact is verified and reported, and only a signature that does"
                    + " not match its artifact blocks");
        }
        session.addOnSessionEndedHandler(created::endSession);
        return created;
    }

    private static VerificationMode mode(RepositorySystemSession session) {
        return VerificationMode.parse(ConfigUtils.getString(
                session, SigmundConfigurationKeys.DEFAULT_VERIFY, SigmundConfigurationKeys.CONFIG_PROP_VERIFY));
    }

    /**
     * The build's root directory: the one Maven identifies by its {@code .mvn} directory, else the directory Maven
     * was started in.
     *
     * @param mavenSession the Maven session
     * @return the root directory
     */
    public static Path rootDirectory(MavenSession mavenSession) {
        try {
            return mavenSession.getRootDirectory();
        } catch (IllegalStateException noDotMvn) {
            // Maven finds no root without a .mvn directory, which loading this extension from .mvn/extensions.xml implies
            return mavenSession.getTopDirectory();
        }
    }

    /**
     * Creates an enforcing verifier from an explicit configuration file. The caller closes it.
     *
     * @param configFile the {@code sigmund.yaml} to load
     * @return a new verifier
     * @throws PolicyConfigException if the file is missing, cannot be parsed or its
     *         policy cannot be compiled
     */
    public static SigmundSessionVerifier create(Path configFile) {
        return create(configFile, VerificationMode.ENFORCE);
    }

    /**
     * Creates a verifier from an explicit configuration file. The caller closes it.
     *
     * @param configFile the {@code sigmund.yaml} to load
     * @param mode whether an outcome the policy blocks refuses the artifact ({@code ENFORCE}) or is only reported,
     *        {@code FAILED} still refusing it ({@code OBSERVE})
     * @return a new verifier
     * @throws PolicyConfigException if the file is missing, cannot be parsed or its
     *         policy cannot be compiled
     * @throws IllegalArgumentException if the mode is {@code OFF}, which needs no verifier
     */
    public static SigmundSessionVerifier create(Path configFile, VerificationMode mode) {
        if (mode == VerificationMode.OFF) {
            throw new IllegalArgumentException("a verifier enforces or observes");
        }
        return new SigmundSessionVerifier(loadConfig(requireNonNull(configFile), configFile.getParent()), mode);
    }

    private static Path locate(RepositorySystemSession session, Path rootDirectory) {
        String explicit = ConfigUtils.getString(session, null, SigmundConfigurationKeys.CONFIG_PROP_CONFIG);
        return ConfigLoader.locate(explicit == null ? null : Path.of(explicit), rootDirectory);
    }

    private static SigmundConfig loadConfig(Path located, Path rootDirectory) {
        if (located == null) {
            LOGGER.warn(withoutPolicy("Sigmund found no sigmund.yaml in " + rootDirectory + " or the user config"));
            return SigmundConfig.EMPTY;
        }
        LOGGER.info("Sigmund verifies artifacts with {}", located);
        SigmundConfig config = ConfigLoader.load(located);
        if (!config.trustPolicySpec().declared()) {
            LOGGER.warn(withoutPolicy(located + " has no rules"));
        }
        return config;
    }

    /**
     * Says that no policy is in force, and what the session does instead, after saying why.
     *
     * @param why why there is no policy, such as {@code sigmund.yaml has no rules}
     * @return the warning
     */
    static String withoutPolicy(String why) {
        return why + "; without a policy Sigmund observes, and only signatures that do not match their artifact block";
    }

    /**
     * The file extensions of the signature sidecars the configured tools read, such as {@code .asc}.
     *
     * @return the signature file extensions, each starting with a dot
     */
    public Set<String> signatureExtensions() {
        return sigmund.signatureFileExtensions();
    }

    /**
     * Whether the artifact is itself a signature file of a configured format, which is evidence for another
     * artifact and is not verified in its own right.
     *
     * @param artifact the artifact
     * @return {@code true} for a signature, such as {@code lib-1.0.jar.asc}
     */
    public boolean isSignature(Artifact artifact) {
        String extension = "." + artifact.getExtension();
        return signatureExtensions().stream().anyMatch(extension::endsWith);
    }

    /**
     * The signature artifacts of an artifact, one per configured signature format.
     *
     * @param artifact the artifact
     * @return its signature artifacts, such as {@code lib-1.0.jar.asc}
     */
    public List<Artifact> signaturesOf(Artifact artifact) {
        List<Artifact> signatures = new ArrayList<>();
        for (String extension : signatureExtensions()) {
            signatures.add(new SubArtifact(artifact, "*", "*" + extension));
        }
        return signatures;
    }

    /**
     * Whether the file already passed {@link #check} in this session.
     *
     * @param artifactFile the artifact file
     * @return {@code true} when it passed
     */
    public boolean hasPassed(Path artifactFile) {
        return passed.contains(artifactFile);
    }

    /**
     * Decides whether an artifact may be used, given what became of its signature files.
     *
     * <p>
     * A signature that could not be obtained is evidence that was not delivered, which leaves the artifact
     * {@code INDETERMINATE} ({@code DISCOVERY_UNAVAILABLE}) for the policy to judge, as a file that cannot be read
     * does. An outcome the policy blocks, and a verification that throws, refuse the artifact. An observing verifier
     * refuses only what Sigmund refuses without a policy — a {@code FAILED} artifact, or one whose verification
     * throws — and logs any other outcome the policy blocks as an error, letting the artifact pass. Otherwise the
     * artifact passes: an outcome the policy warns about is logged as a warning, any other at debug, and the file is
     * remembered as passed.
     *
     * @param artifact the artifact
     * @param artifactFile its file
     * @param sidecars what became of each of its signature files
     * @param repository the repository it came from, or {@code null} when not known
     * @return why the artifact must not be used, or {@code null} when it may
     */
    public SigmundVerificationException check(
            Artifact artifact, Path artifactFile, List<Sidecar> sidecars, RemoteRepository repository) {
        List<Path> evidence = new ArrayList<>(sidecars.size());
        List<EvidenceWithoutClaims> undelivered = new ArrayList<>();
        for (Sidecar sidecar : sidecars) {
            if (sidecar.failure() != null) {
                undelivered.add(undelivered(sidecar, repository));
            } else if (sidecar.path() != null) {
                evidence.add(sidecar.path());
            }
        }
        Verdict verdict;
        try {
            verdict = verify(artifact, artifactFile, evidence, undelivered);
        } catch (RuntimeException e) {
            return new SigmundVerificationException(
                    artifact, repository, "Could not verify " + artifact + ": " + e.getMessage(), e);
        }
        if (verdict.blocks() && !observed(verdict)) {
            return new SigmundVerificationException(artifact, repository, verdict.message());
        }
        if (verdict.blocks()) {
            LOGGER.error("{} (observed, not blocked)", verdict.message());
        } else if (verdict.action() == EnforcementAction.WARN) {
            LOGGER.warn(verdict.message());
        } else {
            LOGGER.debug(verdict.message());
        }
        passed.add(artifactFile);
        return null;
    }

    private boolean observed(Verdict verdict) {
        return mode == VerificationMode.OBSERVE && verdict.outcome() != ArtifactOutcome.FAILED;
    }

    /**
     * How this verifier treats an outcome the policy blocks.
     *
     * @return {@code ENFORCE} or {@code OBSERVE}
     */
    public VerificationMode mode() {
        return mode;
    }

    private static EvidenceWithoutClaims undelivered(Sidecar sidecar, RemoteRepository repository) {
        String from = repository == null ? "" : " from " + repository.getId();
        return EvidenceWithoutClaims.undelivered(sidecar.path(), Evidence.SOURCE_SIDECAR,
                sidecar.failure().getMessage() + from);
    }

    /**
     * Assesses one artifact against the policy and resolves whether its outcome blocks.
     *
     * @param artifact the artifact, whose coordinates select the applicable rule
     * @param artifactFile the downloaded file
     * @param evidenceFiles the signature sidecars downloaded alongside it, possibly none
     * @return the outcome, the policy's action for it, and a description for the user
     */
    public Verdict verify(Artifact artifact, Path artifactFile, List<Path> evidenceFiles) {
        return verify(artifact, artifactFile, evidenceFiles, List.of());
    }

    /**
     * Assesses one artifact against the policy, given signature sidecars that could not be fetched as well as the
     * ones that were, and resolves whether its outcome blocks.
     *
     * <p>
     * Calls are serialized: the resolver downloads in parallel, and Sigmund's tools make no thread-safety promise.
     *
     * @param artifact the artifact, whose coordinates select the applicable rule
     * @param artifactFile the downloaded file
     * @param evidenceFiles the signature sidecars downloaded alongside it, possibly none
     * @param undelivered the sidecars whose transfer failed other than with not-found
     * @return the outcome, the policy's action for it, and a description for the user
     */
    public synchronized Verdict verify(Artifact artifact, Path artifactFile, List<Path> evidenceFiles,
            List<EvidenceWithoutClaims> undelivered) {
        ArtifactResult result = verifier.assess(coords(artifact), artifactFile, evidenceFiles, undelivered);
        summary.add(result);
        EnforcementAction action = VerificationReport.of(List.of(result), policy).enforcement(result);
        return new Verdict(result.outcome(), action, message(result, action));
    }

    private static String message(ArtifactResult result, EnforcementAction action) {
        StringBuilder message = new StringBuilder(result.subject().coords().toString())
                .append(' ')
                .append(result.outcome());
        if (result.reason() != null) {
            message.append(" (").append(result.reason()).append(')');
        }
        message.append(", action ").append(action);
        MatchedRule rule = result.matchedRule();
        message.append(rule == null ? ", no rule matched" : ", " + rule.location() + " '" + rule.pattern() + "'");
        VerificationReport.evidenceWithoutClaims(result).forEach(line -> message.append("; ").append(line));
        VerificationReport.explain(result).forEach(line -> message.append("; ").append(line));
        return message.toString();
    }

    private static ArtifactCoords coords(Artifact a) {
        return new ArtifactCoords(a.getGroupId(), a.getArtifactId(), a.getClassifier(), a.getExtension(), a.getVersion());
    }

    /**
     * Logs what the session verified, then closes the tools: run when the session ends.
     */
    void endSession() {
        try {
            for (SessionSummary.Line line : summary()) {
                log(line);
            }
        } finally {
            close();
        }
    }

    /**
     * What the session verified so far, as logged when it ends: a count of every outcome, then each artifact the
     * policy blocks or warns about.
     *
     * @return the summary lines
     */
    List<SessionSummary.Line> summary() {
        return summary.render(policy, mode);
    }

    private static void log(SessionSummary.Line line) {
        switch (line.level()) {
            case ERROR -> LOGGER.error(line.text());
            case WARN -> LOGGER.warn(line.text());
            case INFO -> LOGGER.info(line.text());
            case DEBUG -> LOGGER.debug(line.text());
        }
    }

    /**
     * Closes the tools.
     */
    @Override
    public void close() {
        sigmund.close();
    }

    /**
     * What verification established about one artifact.
     *
     * @param outcome the rolled-up outcome
     * @param action what the policy does with the outcome: fail resolution, warn, or ignore it
     * @param message the outcome, its reason, the rule that decided and the evidence read, for the user
     */
    public record Verdict(ArtifactOutcome outcome, EnforcementAction action, String message) {

        /**
         * Whether the artifact fails resolution.
         *
         * @return {@code true} when the action is {@link EnforcementAction#FAIL}
         */
        public boolean blocks() {
            return action.blocks();
        }
    }
}
