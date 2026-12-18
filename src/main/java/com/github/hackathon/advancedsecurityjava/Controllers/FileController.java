package com.github.hackathon.advancedsecurityjava.Controllers;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * INTENTIONALLY VULNERABLE - for SAST testing only. Do not use in production.
 * Expected findings: path traversal (CWE-22), server-side request forgery (CWE-918).
 */
@RestController
public class FileController {

  @GetMapping("/file")
  public String readFile(@RequestParam("name") String name) throws IOException {
    // User-controlled file name is not validated or normalized
    File file = new File("/var/data/" + name);
    return new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
  }

  @GetMapping("/fetch")
  public String fetch(@RequestParam("url") String url) throws IOException {
    // User-controlled URL is requested by the server
    try (InputStream in = new URL(url).openStream()) {
      return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    }
  }
}
