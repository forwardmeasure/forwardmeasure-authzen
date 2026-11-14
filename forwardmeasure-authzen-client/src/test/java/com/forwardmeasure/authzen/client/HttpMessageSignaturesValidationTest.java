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

import static org.junit.jupiter.api.Assertions.assertThrows;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class HttpMessageSignaturesValidationTest {
  private static final Instant NOW = Instant.parse("2026-10-28T08:00:00Z");
  private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
  private static final URI TARGET = URI.create("https://entities.test/v1/decisions");
  private static final byte[] BODY = "body".getBytes(StandardCharsets.UTF_8);
  private static KeyPair key, smallKey;

  @BeforeAll
  static void keys() throws Exception {
    var generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    key = generator.generateKeyPair();
    generator.initialize(1024);
    smallKey = generator.generateKeyPair();
  }

  private static HttpMessageSignatures profile(Duration age, Duration skew, String... headers) {
    return new HttpMessageSignatures("tag", List.of(headers), age, skew, CLOCK);
  }

  private static HttpMessageSignatures profile() {
    return profile(Duration.ofSeconds(30), Duration.ofSeconds(2), "x-execution");
  }

  private static Map<String, List<String>> signed(HttpMessageSignatures signer) {
    var headers = new LinkedHashMap<String, List<String>>();
    headers.put("X-Execution", List.of("one"));
    signer
        .sign("POST", TARGET, headers, BODY, "key-1", key.getPrivate())
        .forEach((name, value) -> headers.put(name, List.of(value)));
    return headers;
  }

  private static Map<String, List<String>> with(
      Map<String, List<String>> headers, String name, String value) {
    var copy = new LinkedHashMap<>(headers);
    copy.put(name, List.of(value));
    return copy;
  }

  private static void refused(HttpMessageSignatures verifier, Map<String, List<String>> headers) {
    assertThrows(
        SecurityException.class,
        () -> verifier.verify("POST", TARGET, headers, BODY, ignored -> key.getPublic()));
  }

  @Test
  void rejectsInvalidProfiles() {
    var age = Duration.ofSeconds(30);
    var skew = Duration.ofSeconds(1);
    for (String tag : Arrays.asList(null, " "))
      assertThrows(
          IllegalArgumentException.class,
          () -> new HttpMessageSignatures(tag, List.of(), age, skew, CLOCK));
    for (Duration bad :
        Arrays.asList(null, Duration.ZERO, Duration.ofSeconds(-1), Duration.ofMillis(500)))
      assertThrows(
          IllegalArgumentException.class,
          () -> new HttpMessageSignatures("t", List.of(), bad, skew, CLOCK));
    for (Duration bad : Arrays.asList(null, Duration.ofSeconds(-1)))
      assertThrows(
          IllegalArgumentException.class,
          () -> new HttpMessageSignatures("t", List.of(), age, bad, CLOCK));
    assertThrows(
        NullPointerException.class,
        () -> new HttpMessageSignatures("t", List.of(), age, skew, null));
    for (String header :
        Arrays.asList(
            null, "Upper", "bad header", "content-digest", "signature", "signature-input"))
      assertThrows(
          IllegalArgumentException.class,
          () -> new HttpMessageSignatures("t", Arrays.asList(header), age, skew, CLOCK));
    assertThrows(
        IllegalArgumentException.class,
        () -> new HttpMessageSignatures("t", List.of("x-a", "x-a"), age, skew, CLOCK));
  }

  @Test
  void rejectsInvalidSigningInputs() {
    var signer = profile();
    var headers = Map.of("X-Execution", List.of("one"));
    assertThrows(
        SecurityException.class,
        () -> signer.sign("POST", TARGET, headers, BODY, "key-1", smallKey.getPrivate()));
    assertThrows(
        SecurityException.class, () -> signer.sign("POST", TARGET, headers, BODY, "key-1", null));
    for (String keyId : Arrays.asList(null, " "))
      assertThrows(
          IllegalArgumentException.class,
          () -> signer.sign("POST", TARGET, headers, BODY, keyId, key.getPrivate()));
    for (String owned : List.of("Signature", "Signature-Input", "Content-Digest")) {
      var withOwned = with(new LinkedHashMap<>(headers), owned, "x");
      assertThrows(
          SecurityException.class,
          () -> signer.sign("POST", TARGET, withOwned, BODY, "key-1", key.getPrivate()));
    }
    assertThrows(
        IllegalStateException.class,
        () -> signer.sign("POST", TARGET, headers, null, "key-1", key.getPrivate()));
    for (String value : Arrays.asList("a\nb", "a\rb", null)) {
      var bad = new LinkedHashMap<String, List<String>>();
      bad.put("X-Execution", Arrays.asList(value));
      assertThrows(
          SecurityException.class,
          () -> signer.sign("POST", TARGET, bad, BODY, "key-1", key.getPrivate()));
    }
    var nullValues = new LinkedHashMap<String, List<String>>();
    nullValues.put("X-Execution", null);
    assertThrows(
        SecurityException.class,
        () -> signer.sign("POST", TARGET, nullValues, BODY, "key-1", key.getPrivate()));
    assertThrows(
        SecurityException.class,
        () -> signer.sign("POST", TARGET, Map.of(), BODY, "key-1", key.getPrivate()));
    for (String method : Arrays.asList(null, "post"))
      assertThrows(
          SecurityException.class,
          () -> signer.sign(method, TARGET, headers, BODY, "key-1", key.getPrivate()));
    for (URI target :
        Arrays.asList(
            null,
            URI.create("/relative"),
            URI.create("https://user@entities.test/v1"),
            URI.create("https://entities.test/v1#fragment"),
            URI.create("ftp://entities.test/v1"),
            URI.create("https:///no-host")))
      assertThrows(
          SecurityException.class,
          () -> signer.sign("POST", target, headers, BODY, "key-1", key.getPrivate()));
  }

  @Test
  void rejectsInvalidSignedFieldsAtVerification() {
    var verifier = profile();
    var headers = signed(verifier);
    var input = headers.get("Signature-Input").getFirst();
    var signature = headers.get("Signature").getFirst();

    refused(verifier, with(headers, "Signature", "x".repeat(16385)));
    refused(verifier, with(headers, "Signature-Input", "x".repeat(16385)));
    refused(verifier, with(headers, "Signature", "!!!not-a-dictionary"));
    refused(verifier, with(headers, "Signature-Input", "!!!not-a-dictionary"));
    refused(verifier, with(headers, "Signature", signature + ", sig2=:AAAA:"));
    refused(verifier, with(headers, "Signature", signature.replace("sig1", "other")));
    refused(verifier, with(headers, "Signature-Input", input.replace("sig1", "other")));
    refused(verifier, with(headers, "Signature-Input", input.replace("rsa-pss-sha512", "hmac")));
    refused(verifier, with(headers, "Signature-Input", input.replace("tag=\"tag\"", "tag=\"x\"")));
    refused(
        verifier, with(headers, "Signature-Input", input.replace("alg=\"rsa-pss-sha512\";", "")));
    refused(verifier, with(headers, "Signature-Input", input.replaceAll(";tag=\"tag\"", "")));
    refused(verifier, with(headers, "Signature-Input", input.replaceAll(";expires=\\d+", "")));
    refused(verifier, with(headers, "Signature-Input", input.replaceAll(";created=\\d+", "")));
    refused(verifier, with(headers, "Signature-Input", input.replaceAll(";keyid=\"[^\"]*\"", "")));
    refused(
        verifier,
        with(headers, "Signature-Input", input.replaceAll("keyid=\"[^\"]*\"", "keyid=\" \"")));
    refused(verifier, with(headers, "Signature-Input", input.replaceAll(";nonce=\"[^\"]*\"", "")));
    refused(
        verifier,
        with(headers, "Signature-Input", input.replaceAll("nonce=\"[^\"]*\"", "nonce=\"bad\"")));
    refused(
        verifier,
        with(
            headers,
            "Signature-Input",
            input.replaceAll(
                "nonce=\"[^\"]*\"", "nonce=\"00000000-0000-0000-0000-00000000000G\"")));
    refused(
        verifier,
        with(
            headers,
            "Signature-Input",
            input.replaceAll(
                "nonce=\"[^\"]*\"", "nonce=\"ABCDEFAB-0000-0000-0000-000000000001\"")));
    refused(verifier, with(headers, "Content-Digest", "  "));
    var noExecution = new LinkedHashMap<>(headers);
    noExecution.remove("X-Execution");
    refused(verifier, noExecution);
    var nullValues = new LinkedHashMap<>(headers);
    nullValues.put("X-Execution", null);
    refused(verifier, nullValues);
    var empty = new ArrayList<String>();
    refused(verifier, with(headers, "X-Execution", "a\nb"));
    var emptyList = new LinkedHashMap<>(headers);
    emptyList.put("X-Execution", empty);
    refused(verifier, emptyList);
    var nullEntry = new LinkedHashMap<>(headers);
    nullEntry.put("X-Execution", Arrays.asList((String) null));
    refused(verifier, nullEntry);
  }

  @Test
  void rejectsInvalidValidityWindowsMethodsTargetsAndKeys() {
    var signer = profile(Duration.ofSeconds(60), Duration.ofSeconds(2), "x-execution");
    var headers = signed(signer);
    // Signed for 60s but the verifier only accepts 30s.
    refused(profile(), headers);

    var verifier = profile();
    var valid = signed(verifier);
    assertThrows(
        SecurityException.class,
        () -> verifier.verify(null, TARGET, valid, BODY, ignored -> key.getPublic()));
    assertThrows(
        SecurityException.class,
        () -> verifier.verify("POST", null, valid, BODY, ignored -> key.getPublic()));
    assertThrows(
        SecurityException.class,
        () ->
            verifier.verify(
                "POST",
                URI.create("https://user@entities.test/v1/decisions"),
                valid,
                BODY,
                ignored -> key.getPublic()));
    assertThrows(
        SecurityException.class,
        () -> verifier.verify("POST", TARGET, valid, BODY, ignored -> smallKey.getPublic()));
    assertThrows(
        SecurityException.class,
        () -> verifier.verify("POST", TARGET, valid, null, ignored -> key.getPublic()));
    assertThrows(
        SecurityException.class,
        () ->
            verifier.verify(
                "POST",
                TARGET,
                valid,
                BODY,
                id -> {
                  throw new IllegalStateException("unavailable");
                }));
    var empty = profile(Duration.ofSeconds(30), Duration.ZERO, "x-execution");
    var ok = empty.verify("POST", TARGET, valid, BODY, ignored -> key.getPublic());
    org.junit.jupiter.api.Assertions.assertEquals("key-1", ok.keyId());
  }

  @Test
  void signsWithoutAdditionalHeaders() {
    var bare = profile(Duration.ofSeconds(30), Duration.ofSeconds(2));
    var headers = new LinkedHashMap<String, List<String>>();
    bare.sign("GET", TARGET, headers, BODY, "key-1", key.getPrivate())
        .forEach((name, value) -> headers.put(name, List.of(value)));
    bare.verify("GET", TARGET, headers, BODY, ignored -> key.getPublic());
  }
}
