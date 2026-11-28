package dev.cyberstamp.sigmund.resolver;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.cyberstamp.sigmund.core.ArtifactOutcome;
import dev.cyberstamp.sigmund.core.EnforcementAction;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import org.eclipse.aether.DefaultRepositorySystemSession;
import org.eclipse.aether.artifact.Artifact;
import org.eclipse.aether.artifact.DefaultArtifact;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SigmundSessionVerifierTest {

    private static final Artifact LIB = new DefaultArtifact("org.example:lib:jar:1.0");

    @TempDir
    Path dir;

    private TestKeys.Fixture fixture;
    private SigmundSessionVerifier verifier;

    @BeforeEach
    void setUp() {
        fixture = TestKeys.create(dir);
        verifier = SigmundSessionVerifier.create(fixture.configFile());
    }

    @AfterEach
    void tearDown() {
        verifier.close();
    }

    @Test
    void signedArtifactIsSatisfied() {
        SigmundSessionVerifier.Verdict verdict = verifier.verify(LIB, fixture.artifact(), List.of(fixture.signature()));

        assertThat(verdict.outcome()).isEqualTo(ArtifactOutcome.SATISFIED);
        assertThat(verdict.blocks()).isFalse();
    }

    @Test
    void tamperedArtifactFailsAndBlocks() throws IOException {
        Path tampered = Files.copy(fixture.artifact(), dir.resolve("tampered.jar"));
        Files.write(tampered, new byte[] { 1 }, StandardOpenOption.APPEND);

        SigmundSessionVerifier.Verdict verdict = verifier.verify(LIB, tampered, List.of(fixture.signature()));

        assertThat(verdict.outcome()).isEqualTo(ArtifactOutcome.FAILED);
        assertThat(verdict.action()).isEqualTo(EnforcementAction.FAIL);
        assertThat(verdict.blocks()).isTrue();
    }

    @Test
    void messageSaysWhatHappenedAndWhichRuleDecided() throws IOException {
        Path tampered = Files.copy(fixture.artifact(), dir.resolve("tampered.jar"));
        Files.write(tampered, new byte[] { 1 }, StandardOpenOption.APPEND);

        String message = verifier.verify(LIB, tampered, List.of(fixture.signature())).message();

        assertThat(message).contains("org.example:lib", "FAILED", "FAIL", "org.example:*", "evidence ");
    }

    @Test
    void noClaimUnderAWarnPolicyWarnsWithoutBlocking() {
        TestKeys.Fixture warning = TestKeys.create(dir.resolve("warn"), "defaults:\n  on-no-claim: warn\n");
        try (SigmundSessionVerifier warnVerifier = SigmundSessionVerifier.create(warning.configFile())) {
            SigmundSessionVerifier.Verdict verdict = warnVerifier.verify(LIB, warning.artifact(), List.of());

            assertThat(verdict.outcome()).isEqualTo(ArtifactOutcome.NO_CLAIM);
            assertThat(verdict.action()).isEqualTo(EnforcementAction.WARN);
            assertThat(verdict.blocks()).isFalse();
        }
    }

    @Test
    void unsignedArtifactIsNoClaimAndBlocksByDefault() {
        SigmundSessionVerifier.Verdict verdict = verifier.verify(LIB, fixture.artifact(), List.of());

        assertThat(verdict.outcome()).isEqualTo(ArtifactOutcome.NO_CLAIM);
        assertThat(verdict.blocks()).isTrue();
    }

    @Test
    void unmatchedCoordinateIsNotConfiguredAndBlocksByDefault() {
        SigmundSessionVerifier.Verdict verdict = verifier.verify(
                new DefaultArtifact("com.other:x:jar:1"), fixture.artifact(), List.of(fixture.signature()));

        assertThat(verdict.outcome()).isEqualTo(ArtifactOutcome.NOT_CONFIGURED);
        assertThat(verdict.blocks()).isTrue();
    }

    @Test
    void signatureExtensionsContainAsc() {
        assertThat(verifier.signatureExtensions()).contains(".asc");
    }

    @Test
    void getReturnsOneVerifierPerSessionFromTheConfiguredFile() {
        List<Runnable> sessionEndedHandlers = new ArrayList<>();
        DefaultRepositorySystemSession session = new DefaultRepositorySystemSession(sessionEndedHandlers::add);
        session.setConfigProperty(SigmundConfigurationKeys.CONFIG_PROP_CONFIG, fixture.configFile().toString());

        Path elsewhere = dir.resolve("elsewhere");
        SigmundSessionVerifier first = SigmundSessionVerifier.get(session, () -> elsewhere);
        try {
            assertThat(SigmundSessionVerifier.get(session, () -> elsewhere)).isSameAs(first);
            assertThat(first.verify(LIB, fixture.artifact(), List.of(fixture.signature())).outcome())
                    .isEqualTo(ArtifactOutcome.SATISFIED);
            assertThat(sessionEndedHandlers).hasSize(1);
        } finally {
            sessionEndedHandlers.forEach(Runnable::run);
        }
    }

    @Test
    void getLocatesTheConfigInTheRootDirectory() {
        List<Runnable> sessionEndedHandlers = new ArrayList<>();
        DefaultRepositorySystemSession session = new DefaultRepositorySystemSession(sessionEndedHandlers::add);

        SigmundSessionVerifier located = SigmundSessionVerifier.get(session, () -> fixture.configFile().getParent());
        try {
            assertThat(located.verify(LIB, fixture.artifact(), List.of()).outcome())
                    .as("the policy in the root directory applies")
                    .isEqualTo(ArtifactOutcome.NO_CLAIM);
            assertThat(located.verify(LIB, fixture.artifact(), List.of()).blocks()).isTrue();
        } finally {
            sessionEndedHandlers.forEach(Runnable::run);
        }
    }

    @Test
    void getIsNullWhenVerificationIsOff() {
        DefaultRepositorySystemSession session = new DefaultRepositorySystemSession(handler -> false);
        session.setConfigProperty(SigmundConfigurationKeys.CONFIG_PROP_VERIFY, "off");

        assertThat(SigmundSessionVerifier.get(session, () -> fixture.configFile().getParent())).isNull();
    }

    @Test
    void getEnforcesByDefault() {
        List<Runnable> sessionEndedHandlers = new ArrayList<>();
        DefaultRepositorySystemSession session = new DefaultRepositorySystemSession(sessionEndedHandlers::add);
        try {
            assertThat(SigmundSessionVerifier.get(session, () -> fixture.configFile().getParent()).mode())
                    .isEqualTo(VerificationMode.ENFORCE);
        } finally {
            sessionEndedHandlers.forEach(Runnable::run);
        }
    }

    @Test
    void getObservesWhenAskedInAnyCase() {
        List<Runnable> sessionEndedHandlers = new ArrayList<>();
        DefaultRepositorySystemSession session = new DefaultRepositorySystemSession(sessionEndedHandlers::add);
        session.setConfigProperty(SigmundConfigurationKeys.CONFIG_PROP_VERIFY, "Observe");
        try {
            assertThat(SigmundSessionVerifier.get(session, () -> fixture.configFile().getParent()).mode())
                    .isEqualTo(VerificationMode.OBSERVE);
        } finally {
            sessionEndedHandlers.forEach(Runnable::run);
        }
    }

    @Test
    void anUnknownModeIsAnErrorNamingTheModes() {
        DefaultRepositorySystemSession session = new DefaultRepositorySystemSession(handler -> false);
        session.setConfigProperty(SigmundConfigurationKeys.CONFIG_PROP_VERIFY, "true");

        assertThatThrownBy(() -> SigmundSessionVerifier.get(session, () -> fixture.configFile().getParent()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("enforce, observe, off");
    }

    @Test
    void theWarningWithoutAPolicySaysWhyAndWhatTheSessionDoes() {
        assertThat(SigmundSessionVerifier.withoutPolicy("sigmund.yaml has no rules"))
                .isEqualTo("sigmund.yaml has no rules; without a policy Sigmund observes, and only signatures that"
                        + " do not match their artifact block");
    }

    @Nested
    class Summary {

        @Test
        void countsEveryOutcomeAndListsWhatBlocks() throws IOException {
            Path tampered = Files.copy(fixture.artifact(), dir.resolve("tampered.jar"));
            Files.write(tampered, new byte[] { 1 }, StandardOpenOption.APPEND);
            verifier.verify(LIB, fixture.artifact(), List.of(fixture.signature()));
            verifier.verify(new DefaultArtifact("org.example:other:jar:1.0"), tampered, List.of(fixture.signature()));

            List<SessionSummary.Line> lines = verifier.summary();

            assertThat(lines.get(0)).isEqualTo(new SessionSummary.Line(SessionSummary.Level.INFO,
                    "Sigmund verified 2 artifacts (enforce): SATISFIED 1, FAILED 1"));
            assertThat(lines).contains(
                    new SessionSummary.Line(SessionSummary.Level.ERROR, "FAILED (1)"),
                    new SessionSummary.Line(SessionSummary.Level.ERROR, "  org.example:other:1.0 [blocks]"));
            assertThat(lines).extracting(SessionSummary.Line::text).noneMatch(text -> text.contains("org.example:lib"));
        }

        @Test
        void listsWhatWouldBlockWhenObserving() {
            try (SigmundSessionVerifier observer = SigmundSessionVerifier.create(fixture.configFile(),
                    VerificationMode.OBSERVE)) {
                observer.verify(LIB, fixture.artifact(), List.of());

                assertThat(observer.summary()).containsExactly(
                        new SessionSummary.Line(SessionSummary.Level.INFO,
                                "Sigmund verified 1 artifact (observe): NO_CLAIM 1"),
                        new SessionSummary.Line(SessionSummary.Level.WARN, "NO_CLAIM (1)"),
                        new SessionSummary.Line(SessionSummary.Level.WARN, "  org.example:lib:1.0 [would block]"));
            }
        }

        @Test
        void keepsTheLatestResultOfAnArtifactVerifiedAgain() {
            verifier.verify(LIB, fixture.artifact(), List.of());
            verifier.verify(LIB, fixture.artifact(), List.of(fixture.signature()));

            assertThat(verifier.summary()).containsExactly(new SessionSummary.Line(SessionSummary.Level.INFO,
                    "Sigmund verified 1 artifact (enforce): SATISFIED 1"));
        }

        @Test
        void saysNoPolicyIsInForce() throws IOException {
            String config = Files.readString(fixture.configFile());
            Path observing = Files.writeString(dir.resolve("observing.yaml"),
                    config.substring(0, config.indexOf("rules:")) + config.substring(config.indexOf("verification:")));
            try (SigmundSessionVerifier noPolicy = SigmundSessionVerifier.create(observing)) {
                noPolicy.verify(LIB, fixture.artifact(), List.of());

                assertThat(noPolicy.summary().get(0).text()).startsWith("Sigmund verified 1 artifact (no policy, observing)");
            }
        }
    }
}
