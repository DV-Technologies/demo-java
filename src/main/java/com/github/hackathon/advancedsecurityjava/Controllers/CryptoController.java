package com.github.hackathon.advancedsecurityjava.Controllers;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Base64;
import java.util.Random;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * INTENTIONALLY VULNERABLE - for SAST testing only. Do not use in production.
 * Expected findings: weak hash (CWE-328), weak cipher / ECB mode (CWE-327),
 * hard-coded key and password (CWE-321, CWE-798), insecure random (CWE-330).
 */
@RestController
public class CryptoController {

  // Hard-coded secrets (fake values for testing)
  private static final String SECRET_KEY = "12345678";
  private static final String DB_PASSWORD = "P@ssw0rd123!";

  @GetMapping("/hash")
  public String hash(@RequestParam("value") String value) throws Exception {
    // MD5 is a broken hash algorithm
    MessageDigest digest = MessageDigest.getInstance("MD5");
    byte[] bytes = digest.digest(value.getBytes(StandardCharsets.UTF_8));
    StringBuilder hex = new StringBuilder();
    for (byte b : bytes) {
      hex.append(String.format("%02x", b));
    }
    return hex.toString();
  }

  @GetMapping("/encrypt")
  public String encrypt(@RequestParam("value") String value) throws Exception {
    // DES in ECB mode with a hard-coded key
    Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
    cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(SECRET_KEY.getBytes(StandardCharsets.UTF_8), "DES"));
    byte[] encrypted = cipher.doFinal(value.getBytes(StandardCharsets.UTF_8));
    return Base64.getEncoder().encodeToString(encrypted);
  }

  @GetMapping("/token")
  public String token() {
    // java.util.Random is not cryptographically secure
    Random random = new Random();
    return Long.toHexString(random.nextLong());
  }

  @GetMapping("/dbcheck")
  public String dbCheck() throws SQLException {
    // Hard-coded database credentials
    try (Connection connection = DriverManager.getConnection("jdbc:sqlite:database.sqlite", "admin", DB_PASSWORD)) {
      return connection.isValid(2) ? "ok" : "unavailable";
    }
  }
}
