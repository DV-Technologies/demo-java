package com.github.hackathon.advancedsecurityjava.Controllers;

import java.io.IOException;

import javax.servlet.http.HttpServletResponse;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * INTENTIONALLY VULNERABLE - for SAST testing only. Do not use in production.
 * Expected findings: reflected cross-site scripting (CWE-79), open redirect (CWE-601).
 */
@RestController
public class XssController {

  @GetMapping(value = "/hello", produces = "text/html")
  public String hello(@RequestParam("name") String name) {
    // User input is written into HTML without encoding
    return "<html><body><h1>Hello " + name + "</h1></body></html>";
  }

  @GetMapping("/redirect")
  public void redirect(@RequestParam("target") String target, HttpServletResponse response) throws IOException {
    // User-controlled redirect target is not validated
    response.sendRedirect(target);
  }
}
