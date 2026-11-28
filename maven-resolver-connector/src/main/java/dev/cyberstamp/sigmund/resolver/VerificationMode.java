package dev.cyberstamp.sigmund.resolver;

import java.util.Arrays;
import java.util.Locale;
import java.util.stream.Collectors;

/**
 * How the extension verifies in a session, set by {@link SigmundConfigurationKeys#CONFIG_PROP_VERIFY}.
 *
 * <p>
 * The mode decides whether an outcome the policy blocks fails resolution, never what the outcome is: an observing
 * run reaches every verdict an enforcing one does, and reports it.
 */
public enum VerificationMode {

    /** Every artifact is verified, and one whose outcome the policy blocks fails resolution. */
    ENFORCE,

    /**
     * Every artifact is verified and every outcome reported, and only what Sigmund blocks without a policy fails
     * resolution: a {@code FAILED} artifact, the attack signal, which no setting relaxes, or one whose verification
     * throws. Any other outcome the policy would block is logged as an error. For seeing what a policy would block,
     * or for a bootstrap run that has to resolve what the policy does not yet cover.
     */
    OBSERVE,

    /** Nothing is verified. */
    OFF;

    /**
     * Reads a mode from its name, ignoring case.
     *
     * @param value the configured value, such as {@code observe}
     * @return the mode
     * @throws IllegalArgumentException if the value names no mode
     */
    public static VerificationMode parse(String value) {
        for (VerificationMode mode : values()) {
            if (mode.name().equalsIgnoreCase(value.trim())) {
                return mode;
            }
        }
        throw new IllegalArgumentException(SigmundConfigurationKeys.CONFIG_PROP_VERIFY + " is '" + value
                + "', expected one of " + names());
    }

    private static String names() {
        return Arrays.stream(values())
                .map(mode -> mode.name().toLowerCase(Locale.ROOT))
                .collect(Collectors.joining(", "));
    }
}
