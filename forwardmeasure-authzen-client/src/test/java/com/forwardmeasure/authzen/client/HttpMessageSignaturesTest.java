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
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.net.URI;
import java.nio.charset.StandardCharsets;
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

class HttpMessageSignaturesTest {
  private static KeyPair key, anotherKey;
  private static final Instant NOW = Instant.parse("2026-10-28T08:00:00Z");
  private static final URI TARGET = URI.create("https://entities.test/v1/decisions?mode=apply");
  private static final byte[] BODY = "decision bytes".getBytes(StandardCharsets.UTF_8);

  @BeforeAll
  static void keys() throws Exception {
    var generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    key = generator.generateKeyPair();
    anotherKey = generator.generateKeyPair();
  }

  private static HttpMessageSignatures profile(Instant now, String tag) {
    return new HttpMessageSignatures(
        tag,
        List.of("authorization", "x-execution"),
        Duration.ofSeconds(30),
        Duration.ofSeconds(2),
        Clock.fixed(now, ZoneOffset.UTC));
  }

  private static Map<String, List<String>> signed() {
    var headers = new LinkedHashMap<String, List<String>>();
    headers.put("Authorization", List.of("Bearer test-secret"));
    headers.put("X-Execution", List.of("execution-1"));
    profile(NOW, "effect-v1")
        .sign("POST", TARGET, headers, BODY, "key-1", key.getPrivate())
        .forEach((name, value) -> headers.put(name, List.of(value)));
    return headers;
  }

  @Test
  void verifiesTheCompleteSignedKeyIdentifier() {
    var verifier = profile(NOW, "effect-v1");
    String keyId = "key-".repeat(5000) + "last";
    var headers = new LinkedHashMap<String, List<String>>();
    headers.put("Authorization", List.of("Bearer test-secret"));
    headers.put("X-Execution", List.of("execution-1"));
    verifier
        .sign("POST", TARGET, headers, BODY, keyId, key.getPrivate())
        .forEach((name, value) -> headers.put(name, List.of(value)));
    org.junit.jupiter.api.Assertions.assertTrue(verifier.covers(headers));
    var verified =
        verifier.verify(
            "POST",
            TARGET,
            headers,
            BODY,
            requested -> keyId.equals(requested) ? key.getPublic() : null);
    assertEquals(keyId, verified.keyId());
    assertThrows(
        SecurityException.class,
        () -> verifier.verify("POST", TARGET, headers, BODY, ignored -> anotherKey.getPublic()));
  }

  @Test
  void checksExactBytesMethodDestinationIdentityAndBearer() {
    var verifier = profile(NOW, "effect-v1");
    var headers = signed();
    var verified =
        verifier.verify(
            "POST", TARGET, headers, BODY, id -> id.equals("key-1") ? key.getPublic() : null);
    assertEquals("key-1", verified.keyId());
    assertEquals(NOW.plusSeconds(30), verified.expiresAt());
    assertNotEquals(
        verified.nonce(),
        verifier.verify("POST", TARGET, signed(), BODY, ignored -> key.getPublic()).nonce());
    assertThrows(
        SecurityException.class,
        () -> verifier.verify("PUT", TARGET, headers, BODY, ignored -> key.getPublic()));
    for (String target :
        List.of(
            "https://other.test/v1/decisions?mode=apply",
            "https://entities.test/v1/other?mode=apply",
            "https://entities.test/v1/decisions?mode=read"))
      assertThrows(
          SecurityException.class,
          () ->
              verifier.verify(
                  "POST", URI.create(target), headers, BODY, ignored -> key.getPublic()));
    assertThrows(
        SecurityException.class,
        () ->
            verifier.verify(
                "POST",
                TARGET,
                headers,
                "different".getBytes(StandardCharsets.UTF_8),
                ignored -> key.getPublic()));
    for (String name : List.of("Authorization", "X-Execution", "Content-Digest")) {
      var changed = new LinkedHashMap<>(headers);
      changed.put(name, List.of("changed"));
      var failure =
          assertThrows(
              SecurityException.class,
              () -> verifier.verify("POST", TARGET, changed, BODY, ignored -> key.getPublic()));
      assertFalse(failure.getMessage().contains("test-secret"));
      assertNull(failure.getCause());
    }
  }

  @Test
  void rejectsExpiredFutureWrongProfileUnknownKeyAndMalformedOrDuplicateFields() {
    var headers = signed();
    for (Instant now : List.of(NOW.plusSeconds(33), NOW.minusSeconds(3)))
      assertThrows(
          SecurityException.class,
          () ->
              profile(now, "effect-v1")
                  .verify("POST", TARGET, headers, BODY, ignored -> key.getPublic()));
    assertThrows(
        SecurityException.class,
        () ->
            profile(NOW, "another-profile")
                .verify("POST", TARGET, headers, BODY, ignored -> key.getPublic()));
    var verifier = profile(NOW, "effect-v1");
    assertThrows(
        SecurityException.class,
        () -> verifier.verify("POST", TARGET, headers, BODY, ignored -> anotherKey.getPublic()));
    assertThrows(
        SecurityException.class,
        () -> verifier.verify("POST", TARGET, headers, BODY, ignored -> null));
    for (String field :
        List.of("Signature", "Signature-Input", "Content-Digest", "Authorization")) {
      var missing = new LinkedHashMap<>(headers);
      missing.remove(field);
      assertThrows(
          SecurityException.class,
          () -> verifier.verify("POST", TARGET, missing, BODY, ignored -> key.getPublic()));
      var duplicate = new LinkedHashMap<>(headers);
      duplicate.put(field, List.of(headers.get(field).getFirst(), "second"));
      assertThrows(
          SecurityException.class,
          () -> verifier.verify("POST", TARGET, duplicate, BODY, ignored -> key.getPublic()));
    }
    var repeatedUnsigned = new LinkedHashMap<>(headers);
    repeatedUnsigned.put("Accept", List.of("application/json", "application/problem+json"));
    verifier.verify("POST", TARGET, repeatedUnsigned, BODY, ignored -> key.getPublic());
    var ambiguous = new LinkedHashMap<>(headers);
    ambiguous.put("authorization", headers.get("Authorization"));
    assertThrows(
        SecurityException.class,
        () -> verifier.verify("POST", TARGET, ambiguous, BODY, ignored -> key.getPublic()));
    var wrongCoverage = new LinkedHashMap<>(headers);
    wrongCoverage.put(
        "Signature-Input",
        List.of(
            headers.get("Signature-Input").getFirst().replace("\"x-execution\"", "\"x-forged\"")));
    assertThrows(
        SecurityException.class,
        () -> verifier.verify("POST", TARGET, wrongCoverage, BODY, ignored -> key.getPublic()));
  }
}
