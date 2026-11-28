package dev.cyberstamp.sigmund.core;

import java.nio.file.Path;

/**
 * An evidence file for an artifact that yielded no claim: one its source could not deliver, such
 * as a signature whose transfer from a remote repository failed other than with not-found; one
 * that was found but could not be read; or one whose bytes hold no signature its format
 * recognises, such as an empty {@code .asc} or one without an armored block.
 *
 * <p>
 * It is kept beside an artifact's claims rather than among them, since there is no claim to
 * record. It still counts: an artifact whose evidence did not all yield claims cannot be known
 * to satisfy a rule that rejects surplus claims, and one whose only evidence yielded none is not
 * unsigned. The roll-up reads it as an unresolved claim with its {@code reason}.
 *
 * @param file the evidence file, or where it would have been put for one not delivered
 * @param source the source that supplied it, or was asked for it, such as
 *        {@link Evidence#SOURCE_SIDECAR}
 * @param reason {@link IndeterminateReason#DISCOVERY_UNAVAILABLE} when the source could not
 *        deliver the file, and {@link IndeterminateReason#EVIDENCE_UNREADABLE} when it was found
 *        but could not be read, either of which a later run may not repeat;
 *        {@link IndeterminateReason#EVIDENCE_MALFORMED} when its bytes hold no signature, which
 *        they never will
 * @param digest the digest of the bytes read, or {@code null} when nothing could be read
 * @param message why the file yielded no claim, said after its path in a report
 */
public record EvidenceWithoutClaims(Path file, String source, IndeterminateReason reason, DigestSet digest,
        String message) {

    /**
     * Rejects a record that cannot say what yielded no claim, or why.
     *
     * @throws IllegalArgumentException if the file, source or reason is missing, the reason is
     *         not {@code DISCOVERY_UNAVAILABLE}, {@code EVIDENCE_UNREADABLE} or
     *         {@code EVIDENCE_MALFORMED}, or the digest disagrees with it: present exactly for a
     *         file that was read
     */
    public EvidenceWithoutClaims {
        if (file == null) {
            throw new IllegalArgumentException("evidence without claims must name its file");
        }
        if (source == null || source.isBlank()) {
            throw new IllegalArgumentException("evidence source must not be blank: " + file);
        }
        if (reason != IndeterminateReason.DISCOVERY_UNAVAILABLE && reason != IndeterminateReason.EVIDENCE_UNREADABLE
                && reason != IndeterminateReason.EVIDENCE_MALFORMED) {
            throw new IllegalArgumentException("evidence without claims is undelivered, unreadable or malformed, not "
                    + reason + ": " + file);
        }
        if ((reason == IndeterminateReason.EVIDENCE_MALFORMED) == (digest == null)) {
            throw new IllegalArgumentException("a digest is recorded exactly when the file was read: " + file);
        }
    }

    /**
     * Records a file its source could not deliver: asked for, it neither arrived nor was reported
     * absent, so it may exist and hold a claim. A file reported absent is no evidence and is not
     * recorded.
     *
     * @param file where the file would have been put
     * @param source the source that was asked for it
     * @param message why it was not delivered, as the source said
     * @return the record
     */
    public static EvidenceWithoutClaims undelivered(Path file, String source, String message) {
        return new EvidenceWithoutClaims(file, source, IndeterminateReason.DISCOVERY_UNAVAILABLE, null, message);
    }

    /**
     * Records a file that could not be read.
     *
     * @param file the evidence file
     * @param source the source that supplied it
     * @param message why it could not be read, as the file system said
     * @return the record
     */
    public static EvidenceWithoutClaims unreadable(Path file, String source, String message) {
        return new EvidenceWithoutClaims(file, source, IndeterminateReason.EVIDENCE_UNREADABLE, null, message);
    }

    /**
     * Records a file that was read but holds no signature its format recognises.
     *
     * @param evidence the evidence read
     * @return the record, saying whether the file was empty
     */
    public static EvidenceWithoutClaims holdingNoSignature(Evidence evidence) {
        return new EvidenceWithoutClaims(evidence.file(), evidence.source(), IndeterminateReason.EVIDENCE_MALFORMED,
                evidence.digest(), evidence.text().isBlank() ? "is empty" : "holds no signature");
    }

    /**
     * Describes the file and why it yielded no claim, for a report.
     *
     * @return the description, such as {@code lib.jar.asc could not be fetched: timeout},
     *         {@code lib.jar.asc could not be read: permission denied} or
     *         {@code lib.jar.asc is empty}
     */
    public String describe() {
        if (reason == IndeterminateReason.DISCOVERY_UNAVAILABLE) {
            return file + " could not be fetched" + (message == null ? "" : ": " + message);
        }
        if (reason == IndeterminateReason.EVIDENCE_UNREADABLE) {
            return file + " could not be read" + (message == null ? "" : ": " + message);
        }
        return file + " " + message;
    }
}
