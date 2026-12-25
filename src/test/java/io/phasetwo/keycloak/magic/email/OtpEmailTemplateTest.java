package io.phasetwo.keycloak.magic.email;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import freemarker.core.HTMLOutputFormat;
import freemarker.template.Configuration;
import freemarker.template.TemplateMethodModelEx;
import java.io.File;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.MessageFormat;
import java.util.HashMap;
import java.util.Map;
import java.util.Properties;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Renders the sign-in code email with the real templates and messages. */
class OtpEmailTemplateTest {

  private static final Path ROOT = Path.of("src/main/resources/theme-resources");
  private static final String CODE = "048213";

  private static Properties messages(String lang) throws Exception {
    Properties messages = new Properties();
    try (var in =
        Files.newBufferedReader(
            ROOT.resolve("messages/messages_" + lang + ".properties"), StandardCharsets.UTF_8)) {
      messages.load(in);
    }
    return messages;
  }

  private static String render(String kind, String lang, String minutes) throws Exception {
    Properties messages = messages(lang);
    Configuration cfg = new Configuration(Configuration.VERSION_2_3_32);
    cfg.setDirectoryForTemplateLoading(new File(ROOT.toFile(), "templates/" + kind));
    cfg.setDefaultEncoding("UTF-8");
    cfg.setOutputFormat(HTMLOutputFormat.INSTANCE);
    Map<String, Object> model = new HashMap<>();
    model.put("code", CODE);
    if (minutes != null) {
      model.put("expiryMinutes", minutes);
    }
    TemplateMethodModelEx msg =
        args -> {
          String text = messages.getProperty(args.get(0).toString());
          assertTrue(text != null, "missing message " + args.get(0));
          Object[] params = args.subList(1, args.size()).stream().map(Object::toString).toArray();
          return new MessageFormat(text).format(params);
        };
    model.put("msg", msg);
    StringWriter out = new StringWriter();
    cfg.getTemplate("otp-email.ftl").process(model, out);
    return out.toString();
  }

  @ParameterizedTest
  @CsvSource({"html,en,expires in 5 minutes", "text,en,expires in 5 minutes", "html,ar,5 دقائق", "text,ar,5 دقائق"})
  void showsTheCodeOnceAndTheExpiry(String kind, String lang, String expiry) throws Exception {
    String mail = render(kind, lang, "5");
    assertEquals(2, mail.split(CODE, -1).length);
    assertTrue(mail.contains(expiry));
    Path dir = Files.createDirectories(Path.of("target/otp-email"));
    Files.writeString(dir.resolve(lang + (kind.equals("html") ? ".html" : ".txt")), mail);
  }

  @Test
  void leavesOutTheExpiryWhenUnknown() throws Exception {
    assertFalse(render("html", "en", null).contains("expires in"));
  }

  @Test
  void solidBackgroundsAreWhiteSoDarkModeStaysClean() throws Exception {
    String mail = render("html", "en", "5");
    var solid = Pattern.compile("(?:bgcolor=\"|background-color:)(#\\w+)").matcher(mail);
    int found = 0;
    while (solid.find()) {
      assertEquals("#FFFFFF", solid.group(1));
      found++;
    }
    assertTrue(found > 0);
  }

  @Test
  void arabicIsRightToLeft() throws Exception {
    assertTrue(render("html", "ar", "5").contains("<html dir=\"rtl\" lang=\"ar\">"));
  }

  @ParameterizedTest
  @CsvSource({"en,048213 is your Parcelo sign-in code", "ar,048213 هو رمز تسجيل الدخول إلى Parcelo"})
  void subjectStartsWithTheCode(String lang, String subject) throws Exception {
    // Same parameters as MagicLink.sendOtpEmail: realm, client, code.
    Object[] params = {"parcelo", "app", CODE};
    assertEquals(
        subject, new MessageFormat(messages(lang).getProperty("otpSubject")).format(params));
  }

  @ParameterizedTest
  @CsvSource({"en", "ar"})
  void codeIsASeparateWordWhenAPreviewJoinsTheCells(String lang) throws Exception {
    String text =
        render("html", lang, "5")
            .replaceAll("(?s)<(head|div|h1|p|strong)\\b.*?</\\1>", "")
            .replaceAll(">\\s+", ">")
            .replaceAll("\\s+<", "<")
            .replaceAll("<[^>]*>", "")
            .replace("&nbsp;", " ");
    assertTrue(Pattern.compile("Parcelo\\s+" + CODE + "\\s").matcher(text).find(), text);
  }
}
