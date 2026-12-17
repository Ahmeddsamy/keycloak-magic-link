package io.phasetwo.keycloak.magic.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;
import lombok.extern.jbosslog.JBossLog;

/**
 * App-store review account settings of the direct grant email OTP step.
 *
 * <p>Store reviewers cannot read a mailbox, so for the listed emails no code is emailed and a fixed
 * code configured on the execution is accepted instead. The feature is off unless both properties
 * are set and the code is exactly {@code codeLength} digits. Emails match exactly, ignoring case
 * and surrounding whitespace. The code is never logged.
 */
@JBossLog
final class DirectGrantReviewAccount {

  static final String CONFIG_REVIEW_EMAILS = "ext-direct-grant-otp-review-emails";
  static final String CONFIG_REVIEW_CODE = "ext-direct-grant-otp-review-code";

  /** Event detail set on review-account logins. */
  static final String EVENT_DETAIL_REVIEW_ACCOUNT = "review_account";

  private static final DirectGrantReviewAccount OFF = new DirectGrantReviewAccount(Set.of(), null);

  private static final AtomicBoolean MISCONFIGURED_WARNED = new AtomicBoolean();

  private final Set<String> emails;
  private final byte[] code;

  private DirectGrantReviewAccount(Set<String> emails, byte[] code) {
    this.emails = emails;
    this.code = code;
  }

  static DirectGrantReviewAccount from(Map<String, String> config, int codeLength) {
    if (config == null) {
      return OFF;
    }
    String rawCode = trimToNull(config.get(CONFIG_REVIEW_CODE));
    Set<String> emails = parseEmails(config.get(CONFIG_REVIEW_EMAILS));
    if (rawCode == null || emails.isEmpty()) {
      return OFF;
    }
    if (rawCode.length() != codeLength || !rawCode.chars().allMatch(c -> c >= '0' && c <= '9')) {
      // Read on every direct grant request: warn once per JVM, then only at debug.
      if (MISCONFIGURED_WARNED.compareAndSet(false, true)) {
        log.warnf(
            "Ignoring %s: the review code must be exactly %d digits; review accounts are off",
            CONFIG_REVIEW_CODE, codeLength);
      } else {
        log.debugf("Ignoring %s: not %d digits", CONFIG_REVIEW_CODE, codeLength);
      }
      return OFF;
    }
    return new DirectGrantReviewAccount(emails, rawCode.getBytes(StandardCharsets.UTF_8));
  }

  boolean enabled() {
    return code != null;
  }

  boolean isReviewEmail(String email) {
    String normalized = normalize(email);
    return enabled() && normalized != null && emails.contains(normalized);
  }

  /** Constant-time comparison against the configured code. */
  boolean codeMatches(String otp) {
    if (!enabled() || otp == null) {
      return false;
    }
    return MessageDigest.isEqual(code, otp.getBytes(StandardCharsets.UTF_8));
  }

  private static Set<String> parseEmails(String raw) {
    if (raw == null) {
      return Set.of();
    }
    return Arrays.stream(raw.split(","))
        .map(DirectGrantReviewAccount::normalize)
        .filter(Objects::nonNull)
        .collect(Collectors.toUnmodifiableSet());
  }

  private static String normalize(String email) {
    String trimmed = trimToNull(email);
    return trimmed == null ? null : trimmed.toLowerCase(Locale.ROOT);
  }

  private static String trimToNull(String value) {
    if (value == null) {
      return null;
    }
    String trimmed = value.trim();
    return trimmed.isEmpty() ? null : trimmed;
  }
}
