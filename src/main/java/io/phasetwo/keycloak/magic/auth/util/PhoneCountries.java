package io.phasetwo.keycloak.magic.auth.util;

import java.text.Collator;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The phone page's country list: ISO code, dial code, localized name (CLDR names from the JDK, so
 * Arabic pages get Arabic names) and an example mobile for the placeholder. Saudi Arabia and Egypt
 * come first, then every other country by name in the page's language.
 */
public final class PhoneCountries {

  public static final String CODE = "code";
  public static final String DIAL_CODE = "dialCode";
  public static final String NAME = "name";
  public static final String EXAMPLE = "example";
  /** {@code "true"} for the country picked when a number typed with a shared dial code (+1, +44…) doesn't say more. */
  public static final String MAIN_FOR_DIAL_CODE = "mainForDialCode";

  private static final List<String> FIRST = List.of("SA", "EG");
  // Per (country list, language): a realm has one list and two languages, so this stays tiny.
  private static final Map<String, List<Map<String, String>>> CACHE = new ConcurrentHashMap<>();

  private PhoneCountries() {}

  /**
   * Options for {@code codes} (unknown codes skipped). Plain string maps so FreeMarker and the
   * Keycloakify theme read them without bean wrapping.
   */
  public static List<Map<String, String>> options(List<String> codes, Locale locale) {
    Locale display = locale == null ? Locale.ENGLISH : locale;
    return CACHE.computeIfAbsent(
        display.toLanguageTag() + "|" + String.join(",", codes), k -> build(codes, display));
  }

  private static List<Map<String, String>> build(List<String> codes, Locale display) {
    Collator collator = Collator.getInstance(display);
    List<Map<String, String>> first = new ArrayList<>();
    List<Map<String, String>> rest = new ArrayList<>();
    for (String code : codes) {
      String region = MobileNumbers.region(code);
      if (region == null) continue;
      Map<String, String> option = new LinkedHashMap<>();
      option.put(CODE, region);
      option.put(DIAL_CODE, MobileNumbers.dialCode(region));
      option.put(NAME, name(region, display));
      String example = MobileNumbers.exampleNational(region);
      if (example != null) option.put(EXAMPLE, example);
      option.put(MAIN_FOR_DIAL_CODE, Boolean.toString(MobileNumbers.isMainRegionOfDialCode(region)));
      (FIRST.contains(region) ? first : rest).add(option);
    }
    first.sort(Comparator.comparingInt(o -> FIRST.indexOf(o.get(CODE))));
    rest.sort(Comparator.comparing(o -> o.get(NAME), collator));
    first.addAll(rest);
    return first.stream().map(Map::copyOf).toList();
  }

  /** Localized country name, or the ISO code when the JDK has none. */
  static String name(String region, Locale locale) {
    String name = Locale.of("", region).getDisplayCountry(locale);
    return name == null || name.isBlank() ? region : name;
  }
}
