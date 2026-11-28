package dev.cyberstamp.sigmund.resolver;

import dev.cyberstamp.sigmund.core.ArtifactCoords;
import dev.cyberstamp.sigmund.core.ArtifactOutcome;
import dev.cyberstamp.sigmund.core.ArtifactResult;
import dev.cyberstamp.sigmund.core.EnforcementAction;
import dev.cyberstamp.sigmund.core.TrustPolicy;
import dev.cyberstamp.sigmund.core.VerificationReport;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * What a session verified, rendered at its end from the shared core report, so the extension states its outcomes
 * as the goal and the CLI do.
 *
 * <p>
 * One result is kept per artifact, the latest, since a blocked artifact may be asked for again by later projects of
 * the build. The summary counts every outcome and lists each artifact the policy blocks or warns about: under
 * {@link VerificationMode#OBSERVE}, an artifact the policy would block and observing let through is listed as
 * {@code [would block]}, since those are what the policy author has to act on. Ignored artifacts are only counted,
 * and listed at debug.
 */
final class SessionSummary {

    /**
     * The severity a summary line is logged at.
     */
    enum Level {
        DEBUG,
        INFO,
        WARN,
        ERROR
    }

    /**
     * One line of the summary.
     *
     * @param level the severity to log it at
     * @param text the line
     */
    record Line(Level level, String text) {
    }

    private final Map<ArtifactCoords, ArtifactResult> results = new LinkedHashMap<>();

    /**
     * Records a result, replacing an earlier one for the same artifact.
     *
     * @param result what verification established about an artifact
     */
    synchronized void add(ArtifactResult result) {
        results.remove(result.subject().coords());
        results.put(result.subject().coords(), result);
    }

    /**
     * Renders the summary.
     *
     * @param policy the policy the session applied, which decides what blocks
     * @param mode whether the session enforced or observed
     * @return the lines to log, a count line first
     */
    synchronized List<Line> render(TrustPolicy policy, VerificationMode mode) {
        VerificationReport report = VerificationReport.of(List.copyOf(results.values()), policy);
        List<Line> lines = new ArrayList<>();
        lines.add(new Line(Level.INFO, countLine(report, policy, mode)));
        report.byOutcome().forEach((outcome, outcomeResults) -> {
            if (outcome != ArtifactOutcome.SATISFIED) {
                addSection(lines, report, mode, outcome, outcomeResults);
            }
        });
        return List.copyOf(lines);
    }

    private static String countLine(VerificationReport report, TrustPolicy policy, VerificationMode mode) {
        int total = report.counts().values().stream().mapToInt(Integer::intValue).sum();
        String how = !policy.declared() ? "no policy, observing" : mode.name().toLowerCase();
        String counts = report.counts().entrySet().stream()
                .map(entry -> entry.getKey() + " " + entry.getValue())
                .collect(Collectors.joining(", "));
        return "Sigmund verified " + total + " artifact" + (total == 1 ? "" : "s") + " (" + how + ")"
                + (counts.isEmpty() ? "" : ": " + counts);
    }

    private static void addSection(List<Line> lines, VerificationReport report, VerificationMode mode,
            ArtifactOutcome outcome, List<ArtifactResult> outcomeResults) {
        List<Line> artifactLines = new ArrayList<>();
        Level sectionLevel = Level.INFO;
        for (ArtifactResult result : outcomeResults) {
            Level level = levelOf(report, mode, result);
            if (level.compareTo(sectionLevel) > 0) {
                sectionLevel = level;
            }
            artifactLines.add(new Line(level, "  " + describe(report, mode, result)));
            for (String evidence : VerificationReport.evidenceWithoutClaims(result)) {
                artifactLines.add(new Line(level, "    " + evidence));
            }
        }
        lines.add(new Line(sectionLevel, report.heading(outcome)));
        lines.addAll(artifactLines);
    }

    private static Level levelOf(VerificationReport report, VerificationMode mode, ArtifactResult result) {
        return switch (report.enforcement(result)) {
            case FAIL -> wouldBlock(report, mode, result) ? Level.WARN : Level.ERROR;
            case WARN -> Level.WARN;
            case IGNORE -> Level.DEBUG;
        };
    }

    private static String describe(VerificationReport report, VerificationMode mode, ArtifactResult result) {
        if (wouldBlock(report, mode, result)) {
            return result.subject().coords() + " [would block]";
        }
        return report.describe(result);
    }

    private static boolean wouldBlock(VerificationReport report, VerificationMode mode, ArtifactResult result) {
        return mode == VerificationMode.OBSERVE
                && report.enforcement(result) == EnforcementAction.FAIL
                && result.outcome() != ArtifactOutcome.FAILED;
    }
}
