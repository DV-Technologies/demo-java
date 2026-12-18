package com.github.hackathon.advancedsecurityjava.Controllers;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * INTENTIONALLY VULNERABLE - for SAST testing only. Do not use in production.
 * Expected finding: OS command injection (CWE-78).
 */
@RestController
public class CommandController {

  @GetMapping("/ping")
  public String ping(@RequestParam("host") String host) throws IOException {
    // User input is concatenated into a shell command
    String[] command = { "sh", "-c", "ping -c 1 " + host };
    Process process = Runtime.getRuntime().exec(command);

    StringBuilder output = new StringBuilder();
    try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
      String line;
      while ((line = reader.readLine()) != null) {
        output.append(line).append("\n");
      }
    }
    return output.toString();
  }
}
