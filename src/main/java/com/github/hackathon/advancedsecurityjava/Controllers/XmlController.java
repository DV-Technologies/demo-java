package com.github.hackathon.advancedsecurityjava.Controllers;

import java.io.ByteArrayInputStream;
import java.io.ObjectInputStream;
import java.io.StringReader;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;

/**
 * INTENTIONALLY VULNERABLE - for SAST testing only. Do not use in production.
 * Expected findings: XML external entity injection (CWE-611),
 * deserialization of untrusted data (CWE-502).
 */
@RestController
public class XmlController {

  @PostMapping("/xml")
  public String parseXml(@RequestBody String xml) throws Exception {
    // XML parser is used with default settings (external entities not disabled)
    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    DocumentBuilder builder = factory.newDocumentBuilder();
    Document document = builder.parse(new InputSource(new StringReader(xml)));
    return document.getDocumentElement().getNodeName();
  }

  @PostMapping("/deserialize")
  public String deserialize(@RequestBody byte[] data) throws Exception {
    // Untrusted bytes are deserialized
    try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(data))) {
      Object object = in.readObject();
      return String.valueOf(object);
    }
  }
}
