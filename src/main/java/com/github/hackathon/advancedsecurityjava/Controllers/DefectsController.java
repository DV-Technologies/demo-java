package com.github.hackathon.advancedsecurityjava.Controllers;

import java.io.FileInputStream;
import java.io.IOException;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * INTENTIONALLY DEFECTIVE - for SAST testing only. Do not use in production.
 * Expected findings: resource leak, null pointer dereference,
 * and path traversal (CWE-22) on the user-supplied path.
 */
@RestController
public class DefectsController {

  @GetMapping("/defects/leak")
  public String leak(@RequestParam("path") String path) throws IOException {
    // The stream is never closed
    FileInputStream in = new FileInputStream(path);
    return String.valueOf(in.read());
  }

  @GetMapping("/defects/npe")
  public int nullDereference(@RequestParam(name = "value", required = false) String value) {
    String result = null;
    if (value != null && value.isEmpty()) {
      result = value;
    }
    // result is null whenever the condition above is false
    return result.length();
  }
}
