package io.phasetwo.keycloak.magic.auth.util;

import com.google.i18n.phonenumbers.NumberParseException;
import com.google.i18n.phonenumbers.PhoneNumberUtil;
import com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberFormat;
import com.google.i18n.phonenumbers.PhoneNumberUtil.PhoneNumberType;
import com.google.i18n.phonenumbers.Phonenumber.PhoneNumber;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Set;
import java.util.SortedSet;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * Mobile numbers of every country. Saudi and Egyptian numbers keep the exact rules of {@link
 * SupportedMobile} (shared with the backend and the app); every other country is checked against
 * Google's libphonenumber metadata: the number must be valid and a mobile line. Same policy as the
 * backend's {@code mobile-number.ts}.
 */
public final class MobileNumbers {

  private static final PhoneNumberUtil UTIL = PhoneNumberUtil.getInstance();

  /**
   * Line types that can receive WhatsApp/SMS. FIXED_LINE_OR_MOBILE covers numbering plans (e.g.
   * US/Canada) that don't tell mobiles apart.
   */
  private static final Set<PhoneNumberType> MOBILE_TYPES =
      EnumSet.of(PhoneNumberType.MOBILE, PhoneNumberType.FIXED_LINE_OR_MOBILE);

  private static final String UNKNOWN_REGION = "ZZ";
  private static final String INTERNATIONAL_PREFIX = "00";
  private static final Pattern DIGITS = Pattern.compile("^\\d+$");

  /**
   * Regions left out of agent sign-in by product decision: not listed, not accepted by any
   * country setting (including {@code *}), and their numbers are rejected.
   */
  public static final Set<String> EXCLUDED_REGIONS = Set.of("IL");

  private static final SortedSet<String> REGIONS = buildRegions();

  private static SortedSet<String> buildRegions() {
    SortedSet<String> regions = new TreeSet<>(UTIL.getSupportedRegions());
    regions.removeAll(EXCLUDED_REGIONS);
    return Collections.unmodifiableSortedSet(regions);
  }

  private MobileNumbers() {}

  /** Every ISO 3166-1 alpha-2 region with a numbering plan, sorted, minus {@link #EXCLUDED_REGIONS}. */
  public static SortedSet<String> regions() {
    return REGIONS;
  }

  /** The region for an ISO code (any case, trimmed), or {@code null} when it has no plan. */
  public static String region(String iso) {
    if (iso == null) return null;
    String code = iso.trim().toUpperCase(Locale.ROOT);
    return REGIONS.contains(code) ? code : null;
  }

  /** Dial code with the plus sign ({@code +966}), or {@code null} for an unknown region. */
  public static String dialCode(String region) {
    String code = region(region);
    return code == null ? null : "+" + UTIL.getCountryCodeForRegion(code);
  }

  /**
   * True when {@code region} is the main region of its dial code ({@code US} for +1, {@code GB}
   * for +44): the one to pick when a number typed with that code doesn't say more.
   */
  public static boolean isMainRegionOfDialCode(String region) {
    String code = region(region);
    return code != null
        && code.equals(UTIL.getRegionCodeForCountryCode(UTIL.getCountryCodeForRegion(code)));
  }

  /** An example mobile number of {@code region} in national format, or {@code null}. */
  public static String exampleNational(String region) {
    String code = region(region);
    if (code == null) return null;
    PhoneNumber example = UTIL.getExampleNumberForType(code, PhoneNumberType.MOBILE);
    return example == null ? null : UTIL.format(example, PhoneNumberFormat.NATIONAL);
  }

  /**
   * Normalizes input to the E.164 form of a valid mobile, or {@code null}.
   *
   * <p>Saudi/Egyptian numbers follow {@link SupportedMobile} (local formats with SA/EG selected,
   * {@code +966}/{@code +20} with or without {@code +}/{@code 00}). Other numbers are read
   * internationally ({@code +44 7400 123456}, {@code 0044…}) or, without a prefix, nationally in
   * {@code region} ({@code 07400 123456} with GB selected); the trunk prefix is removed where the
   * country's plan says so.
   *
   * @param region country selected on the form (ISO code), or {@code null}
   */
  public static String normalize(String raw, String region) {
    if (raw == null || raw.isBlank()) return null;
    String selected = region(region);
    String shared = SupportedMobile.normalize(raw, SupportedMobile.Country.fromIso(selected));
    if (shared != null) return shared;

    String value = SupportedMobile.clean(raw);
    boolean international = false;
    if (value.startsWith("+")) {
      value = value.substring(1);
      international = true;
    } else if (value.startsWith(INTERNATIONAL_PREFIX)) {
      value = value.substring(INTERNATIONAL_PREFIX.length());
      international = true;
    }
    if (!DIGITS.matcher(value).matches()) return null;
    if (!international && (selected == null || isSharedRuleRegion(selected))) return null;

    PhoneNumber number;
    try {
      number =
          international
              ? UTIL.parse("+" + value, UNKNOWN_REGION)
              : UTIL.parse(value, selected);
    } catch (NumberParseException e) {
      return null;
    }
    return isOtherMobile(number) ? UTIL.format(number, PhoneNumberFormat.E164) : null;
  }

  /**
   * ISO region of an already-normalized E.164 mobile, or {@code null} when it isn't one (landline,
   * unassigned range, non-canonical form such as a kept trunk 0, non-geographic code).
   */
  public static String regionOf(String e164) {
    if (e164 == null || !e164.startsWith("+")) return null;
    SupportedMobile.Country shared = SupportedMobile.countryOf(e164);
    if (shared != null) return shared.name();
    PhoneNumber number;
    try {
      number = UTIL.parse(e164, UNKNOWN_REGION);
    } catch (NumberParseException e) {
      return null;
    }
    if (!isOtherMobile(number) || !e164.equals(UTIL.format(number, PhoneNumberFormat.E164))) {
      return null;
    }
    return UTIL.getRegionCodeForNumber(number);
  }

  /** A valid mobile outside SA/EG (those two only pass the shared rules). */
  private static boolean isOtherMobile(PhoneNumber number) {
    if (!UTIL.isValidNumber(number)) return false;
    String region = UTIL.getRegionCodeForNumber(number);
    return region != null
        && !isSharedRuleRegion(region)
        && !EXCLUDED_REGIONS.contains(region)
        && MOBILE_TYPES.contains(UTIL.getNumberType(number));
  }

  private static boolean isSharedRuleRegion(String region) {
    return SupportedMobile.Country.fromIso(region) != null;
  }
}
