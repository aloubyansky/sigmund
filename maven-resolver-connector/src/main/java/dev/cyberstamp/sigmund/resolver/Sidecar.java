package dev.cyberstamp.sigmund.resolver;

import static java.util.Objects.requireNonNull;

import java.nio.file.Path;
import org.eclipse.aether.artifact.Artifact;

/**
 * What became of one signature file of an artifact: found at a path, missing, or not obtained because of a
 * failure. A missing signature is no evidence, so the artifact may be no claim; a failure is evidence that may exist
 * but was not delivered, which leaves the artifact undecided rather than unsigned, so a network fault cannot turn a
 * required signature into "unsigned". The policy judges either.
 *
 * @param signature the signature artifact, such as {@code lib-1.0.jar.asc}
 * @param path the signature file, where it would have been put when it could not be obtained, or {@code null}
 *        when it is missing
 * @param failure why it could not be obtained, or {@code null} when it was found or is missing
 */
public record Sidecar(Artifact signature, Path path, Exception failure) {

    /**
     * Creates a sidecar, checking that a failed one names where its file would have been.
     */
    public Sidecar {
        requireNonNull(signature);
        if (failure != null && path == null) {
            throw new IllegalArgumentException("a failed sidecar names where its file would have been");
        }
    }

    /**
     * A signature file that was found.
     *
     * @param signature the signature artifact
     * @param path its file
     * @return the sidecar
     */
    public static Sidecar found(Artifact signature, Path path) {
        return new Sidecar(signature, requireNonNull(path), null);
    }

    /**
     * A signature file that does not exist.
     *
     * @param signature the signature artifact
     * @return the sidecar
     */
    public static Sidecar missing(Artifact signature) {
        return new Sidecar(signature, null, null);
    }

    /**
     * A signature file that could not be obtained.
     *
     * @param signature the signature artifact
     * @param path where its file would have been put
     * @param failure why
     * @return the sidecar
     */
    public static Sidecar failed(Artifact signature, Path path, Exception failure) {
        return new Sidecar(signature, requireNonNull(path), requireNonNull(failure));
    }
}
