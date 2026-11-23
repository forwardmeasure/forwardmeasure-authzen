/*
 * Licensed to the Apache Software Foundation (ASF) under one or more contributor license
 * agreements. See the NOTICE file distributed with this work for additional information regarding
 * copyright ownership. The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with the License. You may obtain a
 * copy of the License at https://www.apache.org/licenses/LICENSE-2.0 Unless required by applicable
 * law or agreed to in writing, software distributed under the License is distributed on an "AS IS"
 * BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License
 * for the specific language governing permissions and limitations under the License.
 */
package com.forwardmeasure.authzen.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * A signed request verified while its content is read (limits sweep s.9, the request-proof body
 * caps): the headers' signature, the content digest included, first; then the content as it
 * streams, its SHA-256 taken on the way and compared at its end. Nothing holds the content, so its
 * size is not bounded, and content that is not what was signed fails at its end by type.
 */
class HttpMessageSignaturesStreamedContentTest {
  private static KeyPair key;
  private static final Instant NOW = Instant.parse("2026-11-22T08:00:00Z");
  private static final URI TARGET = URI.create("https://graphs.test/v1/rebuilds");

  @BeforeAll
  static void keys() throws Exception {
    var generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    key = generator.generateKeyPair();
  }

  private static HttpMessageSignatures profile() {
    return new HttpMessageSignatures(
        "effect-v1",
        List.of("authorization"),
        Duration.ofSeconds(30),
        Duration.ofSeconds(2),
        Clock.fixed(NOW, ZoneOffset.UTC));
  }

  private static Map<String, List<String>> signed(byte[] body) {
    var headers = new LinkedHashMap<String, List<String>>();
    headers.put("Authorization", List.of("Bearer test-secret"));
    profile()
        .sign("POST", TARGET, headers, body, "key-1", key.getPrivate())
        .forEach((name, value) -> headers.put(name, List.of(value)));
    return headers;
  }

  /** 4 MiB plus one byte of content, past the former 64 KiB, generated as it is read. */
  private static byte[] large() {
    byte[] body = new byte[4 * 1024 * 1024 + 1];
    for (int i = 0; i < body.length; i++) body[i] = (byte) (i * 31);
    return body;
  }

  @Test
  void contentOfAnySizeIsVerifiedAsItIsRead() throws Exception {
    byte[] body = large();
    var signed = profile().verifyHeaders("POST", TARGET, signed(body), id -> key.getPublic());
    try (var content =
        HttpMessageSignatures.content(new ByteArrayInputStream(body), signed.contentDigest())) {
      assertFalse(content.verified(), "nothing is verified before the end is read");
      content.transferTo(OutputStream.nullOutputStream());
      assertTrue(content.verified());
      assertEquals(body.length, content.length());
    }
  }

  @Test
  void contentThatIsNotWhatWasSignedFailsAtItsEnd() throws Exception {
    byte[] body = large();
    var signed = profile().verifyHeaders("POST", TARGET, signed(body), id -> key.getPublic());
    byte[] changed = body.clone();
    changed[changed.length - 1] ^= 1;
    InputStream content =
        HttpMessageSignatures.content(new ByteArrayInputStream(changed), signed.contentDigest());
    var refused =
        assertThrows(
            HttpMessageSignatures.SignedContentMismatchException.class,
            () -> content.transferTo(OutputStream.nullOutputStream()));
    assertTrue(refused.getMessage().contains(Integer.toString(changed.length)));
    // Shorter content, cut before its end, fails too.
    InputStream cut =
        HttpMessageSignatures.content(
            new ByteArrayInputStream(body, 0, body.length - 1), signed.contentDigest());
    assertThrows(
        HttpMessageSignatures.SignedContentMismatchException.class,
        () -> cut.transferTo(OutputStream.nullOutputStream()));
  }

  @Test
  void theHeadersAloneAreRefusedAsTheWholeRequestIs() {
    byte[] body = "{}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    var headers = signed(body);
    headers.put("Authorization", List.of("Bearer another"));
    assertThrows(
        SecurityException.class,
        () -> profile().verifyHeaders("POST", TARGET, headers, id -> key.getPublic()));
    assertThrows(
        SecurityException.class,
        () -> profile().verify("POST", TARGET, headers, body, id -> key.getPublic()));
    assertTrue(profile().covers(signed(body)));
    assertFalse(profile().covers(Map.of()));
  }
}
