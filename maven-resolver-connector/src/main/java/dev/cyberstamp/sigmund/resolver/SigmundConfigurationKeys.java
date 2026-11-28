package dev.cyberstamp.sigmund.resolver;

import org.eclipse.aether.RepositorySystemSession;

/**
 * Configuration keys of the Sigmund Maven Resolver extension, read from the session config properties.
 */
public final class SigmundConfigurationKeys {
    private SigmundConfigurationKeys() {
    }

    /**
     * The prefix of every configuration key of the extension, which keeps them apart from Resolver's own
     * {@code aether.} keys.
     */
    public static final String CONFIG_PROPS_PREFIX = "sigmund.resolver.";

    /**
     * How resolved artifacts are verified against the Sigmund trust policy: {@code enforce}, {@code observe} or
     * {@code off} ({@link VerificationMode}). Loading the extension verifies: {@code enforce} applies the policy in
     * {@code sigmund.yaml}, and without one, or without {@code rules}, observes, so only a signature that does not
     * match its artifact blocks. Set {@code observe} to see what a policy would block, or to resolve what it does not
     * yet cover: the policy's outcomes are reported, not enforced, and only {@code FAILED} blocks, as without a
     * policy. Set {@code off} to skip verification.
     *
     * @configurationSource {@link RepositorySystemSession#getConfigProperties()}
     * @configurationType {@link String}
     * @configurationDefaultValue {@link #DEFAULT_VERIFY}
     */
    public static final String CONFIG_PROP_VERIFY = CONFIG_PROPS_PREFIX + "verify";

    /**
     * The default of {@link #CONFIG_PROP_VERIFY}: {@code enforce}.
     */
    public static final String DEFAULT_VERIFY = "enforce";

    /**
     * Path of the {@code sigmund.yaml} to use. When unset, the file is {@code sigmund.yaml} in the build's root
     * directory, then the user's {@code ~/.config/sigmund/sigmund.yaml}.
     *
     * @configurationSource {@link RepositorySystemSession#getConfigProperties()}
     * @configurationType {@link String}
     */
    public static final String CONFIG_PROP_CONFIG = CONFIG_PROPS_PREFIX + "config";
}
