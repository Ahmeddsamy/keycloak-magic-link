<#ftl output_format="plainText">
${msg("otpHeading")}

${msg("otpIntro")}

${code}

<#if expiryMinutes??>${msg("otpExpiry", expiryMinutes)}
</#if>${msg("otpNeverShare")}
${msg("otpIgnore")}

${msg("otpFooter")}
