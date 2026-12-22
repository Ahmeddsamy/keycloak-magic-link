package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.MagicLink.CREATE_NONEXISTENT_USER_CONFIG_PROPERTY;

import io.phasetwo.keycloak.magic.auth.util.MobileNumbers;
import io.phasetwo.keycloak.magic.otp.OtpChannel;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;
import org.keycloak.models.AuthenticatorConfigModel;

/** The {@code ext-phone-otp-*} authenticator config, parsed with safe defaults. */
record PhoneOtpSettings(
    boolean createUsers,
    String role,
    boolean requireRole,
    OtpChannel primaryChannel,
    OtpChannel resendChannel,
    int codeLength,
    int maxAttempts,
    List<Integer> resendCooldownsSeconds,
    int maxSendsPerPhoneHour,
    int maxSendsPerPhoneDay,
    int refusalsPerIpHour,
    int refusalsPerIpDay,
    Set<String> allowedCountries,
    Set<String> smsCountries,
    String defaultCountry) {

  static final String ROLE = "ext-phone-otp-role";
  static final String REQUIRE_ROLE = "ext-phone-otp-require-role";
  static final String CHANNEL = "ext-phone-otp-channel";
  static final String RESEND_CHANNEL = "ext-phone-otp-resend-channel";
  static final String CODE_LENGTH = "ext-phone-otp-code-length";
  static final String MAX_ATTEMPTS = "ext-phone-otp-max-attempts";
  static final String RESEND_COOLDOWNS = "ext-phone-otp-resend-cooldowns";
  static final String MAX_SENDS_PER_PHONE_HOUR = "ext-phone-otp-max-sends-per-phone-hour";
  static final String MAX_SENDS_PER_PHONE_DAY = "ext-phone-otp-max-sends-per-phone-day";
  static final String REFUSALS_PER_IP_HOUR = "ext-phone-otp-refusal-ip-per-hour";
  static final String REFUSALS_PER_IP_DAY = "ext-phone-otp-refusal-ip-per-day";
  static final String ALLOWED_COUNTRIES = "ext-phone-otp-allowed-countries";
  static final String DEFAULT_COUNTRY = "ext-phone-otp-default-country";
  static final String SMS_COUNTRIES = "ext-phone-otp-sms-countries";

  static final String DEFAULT_ROLE = "agent";
  static final int DEFAULT_CODE_LENGTH = 4;
  static final int MIN_CODE_LENGTH = 4;
  static final int MAX_CODE_LENGTH = 8;
  static final int DEFAULT_MAX_ATTEMPTS = 3;
  // First wait is short: WhatsApp can't report a number that isn't on WhatsApp, and the resend
  // (always SMS) is the way out.
  static final String DEFAULT_RESEND_COOLDOWNS = "15,60,120";
  static final int DEFAULT_MAX_SENDS_PER_PHONE_HOUR = 3;
  static final int DEFAULT_MAX_SENDS_PER_PHONE_DAY = 5;
  // Per-IP refusal caps are off unless configured: they need real client IPs (Keycloak's
  // KC_PROXY_TRUSTED_ADDRESSES set to the proxy range), or one shared/spoofed IP breaks them.
  static final int REFUSAL_IP_CAP_OFF = 0;
  // The legacy value: only Saudi Arabia and Egypt until the realm config says otherwise.
  static final String DEFAULT_ALLOWED_COUNTRIES = "EG,SA";
  // SMS is only paid for (and only has sender IDs) in these countries; everyone else gets
  // WhatsApp only, resends included, and never an SMS fallback.
  static final String DEFAULT_SMS_COUNTRIES = "EG,SA";
  static final String DEFAULT_DEFAULT_COUNTRY = "SA";
  /** Country-list value meaning every country with a numbering plan. */
  static final Set<String> ALL_COUNTRIES_VALUES = Set.of("*", "ALL");

  static PhoneOtpSettings from(AuthenticatorConfigModel model) {
    Map<String, String> config =
        model == null || model.getConfig() == null ? Map.of() : model.getConfig();
    int codeLength = intValue(config, CODE_LENGTH, DEFAULT_CODE_LENGTH);
    if (codeLength < MIN_CODE_LENGTH || codeLength > MAX_CODE_LENGTH) {
      codeLength = DEFAULT_CODE_LENGTH;
    }
    Set<String> allowed = countries(config.get(ALLOWED_COUNTRIES), DEFAULT_ALLOWED_COUNTRIES);
    String defaultCountry = MobileNumbers.region(config.get(DEFAULT_COUNTRY));
    if (defaultCountry == null || !allowed.contains(defaultCountry)) {
      defaultCountry =
          allowed.contains(DEFAULT_DEFAULT_COUNTRY)
              ? DEFAULT_DEFAULT_COUNTRY
              : allowed.iterator().next();
    }
    return new PhoneOtpSettings(
        Boolean.parseBoolean(config.getOrDefault(CREATE_NONEXISTENT_USER_CONFIG_PROPERTY, "false")),
        text(config, ROLE, DEFAULT_ROLE),
        // On unless explicitly turned off: an existing account must hold the role to sign in here.
        !"false".equalsIgnoreCase(text(config, REQUIRE_ROLE, "true")),
        OtpChannel.fromConfig(config.get(CHANNEL), OtpChannel.WHATSAPP),
        OtpChannel.fromConfig(config.get(RESEND_CHANNEL), OtpChannel.SMS),
        codeLength,
        intValue(config, MAX_ATTEMPTS, DEFAULT_MAX_ATTEMPTS),
        cooldowns(text(config, RESEND_COOLDOWNS, DEFAULT_RESEND_COOLDOWNS)),
        intValue(config, MAX_SENDS_PER_PHONE_HOUR, DEFAULT_MAX_SENDS_PER_PHONE_HOUR),
        intValue(config, MAX_SENDS_PER_PHONE_DAY, DEFAULT_MAX_SENDS_PER_PHONE_DAY),
        intValue(config, REFUSALS_PER_IP_HOUR, REFUSAL_IP_CAP_OFF),
        intValue(config, REFUSALS_PER_IP_DAY, REFUSAL_IP_CAP_OFF),
        allowed,
        countries(config.get(SMS_COUNTRIES), DEFAULT_SMS_COUNTRIES),
        defaultCountry);
  }

  /** True when sign-in is open to numbers of {@code region} (ISO code). */
  boolean isAllowed(String region) {
    return region != null && allowedCountries.contains(region);
  }

  /**
   * True when codes for {@code region} may go by SMS (first send, resend and the WhatsApp
   * fallback). Every other country is WhatsApp-only.
   */
  boolean smsAllowed(String region) {
    return region != null && smsCountries.contains(region);
  }

  /** Channel of every resend to {@code region}: the configured one, or WhatsApp when SMS isn't. */
  OtpChannel resendChannelFor(String region) {
    return smsAllowed(region) ? resendChannel : OtpChannel.WHATSAPP;
  }

  /** True when only Saudi Arabia and/or Egypt are allowed (the legacy phone page and message). */
  boolean onlySharedRuleCountries() {
    return allowedCountries.stream().allMatch(c -> c.equals("SA") || c.equals("EG"));
  }

  /**
   * Cooldown before the next send after {@code sendCount} sends (escalating, last value sticks).
   */
  int cooldownAfter(int sendCount) {
    if (sendCount <= 0) return 0;
    return resendCooldownsSeconds.get(Math.min(sendCount, resendCooldownsSeconds.size()) - 1);
  }

  /** True when at least one per-IP refusal cap is configured. */
  boolean refusalIpCapEnabled() {
    return refusalsPerIpHour > 0 || refusalsPerIpDay > 0;
  }

  /**
   * Allowed countries as ISO codes in a stable order (Saudi Arabia, Egypt, then the rest
   * alphabetically by code), for the phone form.
   */
  List<String> allowedCountryCodes() {
    List<String> result = new ArrayList<>();
    for (String first : List.of("SA", "EG")) {
      if (allowedCountries.contains(first)) result.add(first);
    }
    allowedCountries.stream().filter(c -> !result.contains(c)).forEach(result::add);
    return result;
  }

  /**
   * Parses a comma-separated ISO list. {@code *} / {@code ALL} means every country with a
   * numbering plan; unknown codes are skipped; nothing usable means {@code fallback}.
   */
  private static Set<String> countries(String value, String fallback) {
    String source = value == null || value.isBlank() ? fallback : value;
    SortedSet<String> result = new TreeSet<>();
    for (String part : source.split(",")) {
      String trimmed = part.trim().toUpperCase(Locale.ROOT);
      if (ALL_COUNTRIES_VALUES.contains(trimmed)) return MobileNumbers.regions();
      String region = MobileNumbers.region(trimmed);
      if (region != null) result.add(region);
    }
    if (result.isEmpty()) return countries(fallback, fallback);
    return Collections.unmodifiableSortedSet(result);
  }

  private static List<Integer> cooldowns(String value) {
    List<Integer> result = new ArrayList<>();
    for (String part : value.split(",")) {
      try {
        int seconds = Integer.parseInt(part.trim());
        if (seconds > 0) result.add(seconds);
      } catch (NumberFormatException ignored) {
        // skip malformed entries
      }
    }
    if (result.isEmpty()) {
      return Arrays.stream(DEFAULT_RESEND_COOLDOWNS.split(",")).map(Integer::valueOf).toList();
    }
    return List.copyOf(result);
  }

  private static String text(Map<String, String> config, String key, String def) {
    String v = config.get(key);
    return v == null || v.isBlank() ? def : v.trim();
  }

  private static int intValue(Map<String, String> config, String key, int def) {
    try {
      int v = Integer.parseInt(text(config, key, String.valueOf(def)));
      return v > 0 ? v : def;
    } catch (NumberFormatException e) {
      return def;
    }
  }
}
