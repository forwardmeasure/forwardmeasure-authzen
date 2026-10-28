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

import com.authlete.hms.ComponentIdentifier;
import com.authlete.hms.SignatureBaseBuilder;
import com.authlete.hms.SignatureField;
import com.authlete.hms.SignatureInputField;
import com.authlete.hms.SignatureMetadata;
import com.authlete.hms.SignatureMetadataParameters;
import java.net.URI;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Function;

/** RFC 9421 parsing/canonicalization by Authlete; RSA-PSS signing by the JCA provider. */
public final class HttpMessageSignatures {
  private static final String ALGORITHM = "rsa-pss-sha512";
  private static final PSSParameterSpec PSS =
      new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1);
  private final String tag;
  private final List<ComponentIdentifier> components;
  private final Duration maximumAge, clockSkew;
  private final Clock clock;

  /** Callers define one fixed profile; received messages cannot choose what must be signed. */
  public HttpMessageSignatures(
      String tag,
      List<String> requiredHeaders,
      Duration maximumAge,
      Duration clockSkew,
      Clock clock) {
    if (tag == null || tag.isBlank())
      throw new IllegalArgumentException("Signature profile tag required");
    if (maximumAge == null
        || maximumAge.isNegative()
        || maximumAge.isZero()
        || maximumAge.toSeconds() < 1
        || clockSkew == null
        || clockSkew.isNegative())
      throw new IllegalArgumentException(
          "Finite positive signature validity and nonnegative clock skew required");
    this.tag = tag;
    this.maximumAge = maximumAge;
    this.clockSkew = clockSkew;
    this.clock = Objects.requireNonNull(clock);
    var names = new ArrayList<>(List.of("@method", "@target-uri", "content-digest"));
    for (String header : requiredHeaders) {
      if (header == null
          || !header.matches("[a-z0-9-]+")
          || names.contains(header)
          || header.equals("signature")
          || header.equals("signature-input"))
        throw new IllegalArgumentException("Unique lowercase covered header names required");
      names.add(header);
    }
    components = names.stream().map(ComponentIdentifier::new).toList();
  }

  /** Returns headers to add after routing, serialization and authentication are complete. */
  public Map<String, String> sign(
      String method,
      URI target,
      Map<String, List<String>> headers,
      byte[] body,
      String keyId,
      PrivateKey key) {
    requireKey(key);
    if (keyId == null || keyId.isBlank())
      throw new IllegalArgumentException("Signing key ID required");
    try {
      var normalized = normalize(headers);
      if (normalized.containsKey("signature")
          || normalized.containsKey("signature-input")
          || normalized.containsKey("content-digest"))
        throw new SecurityException("Signature fields are owned by the sender");
      String digest = digest(body);
      normalized.put("content-digest", digest);
      Instant created = clock.instant().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
      var metadata =
          new SignatureMetadata(
              components,
              new SignatureMetadataParameters()
                  .setAlg(ALGORITHM)
                  .setKeyid(keyId)
                  .setTag(tag)
                  .setNonce(UUID.randomUUID().toString())
                  .setCreated(created)
                  .setExpires(created.plus(maximumAge)));
      var base = base(method, target, normalized, metadata);
      byte[] bytes =
          base.sign(
              input -> {
                try {
                  var signature = signature();
                  signature.initSign(key);
                  signature.update(input);
                  return signature.sign();
                } catch (java.security.GeneralSecurityException failure) {
                  throw new java.security.SignatureException("HTTP signing failed");
                }
              });
      return Map.of(
          "Content-Digest",
          digest,
          "Signature-Input",
          new SignatureInputField(Map.of("sig1", metadata)).serialize(),
          "Signature",
          new SignatureField(Map.of("sig1", bytes)).serialize());
    } catch (SecurityException failure) {
      throw failure;
    } catch (Exception failure) {
      throw new IllegalStateException("HTTP request signing failed");
    }
  }

  /**
   * A valid signature establishes sender integrity; the product must still authorize its effect.
   */
  public Verified verify(
      String method,
      URI target,
      Map<String, List<String>> headers,
      byte[] body,
      Function<String, PublicKey> trustedKeys) {
    try {
      var normalized = normalize(headers);
      String signatureHeader = required(normalized, "signature"),
          inputHeader = required(normalized, "signature-input");
      if (signatureHeader.length() > 16384 || inputHeader.length() > 16384)
        throw new SecurityException("Signature fields exceed the supported size");
      var signatures = SignatureField.parse(signatureHeader);
      var inputs = SignatureInputField.parse(inputHeader);
      if (!signatures.keySet().equals(java.util.Set.of("sig1"))
          || !inputs.keySet().equals(java.util.Set.of("sig1")))
        throw new SecurityException("Exactly one profile signature required");
      var metadata = inputs.get("sig1");
      if (!components.equals(metadata))
        throw new SecurityException("Required request components are not covered");
      var parameters = metadata.getParameters();
      Instant now = clock.instant(),
          created = parameters.getCreated(),
          expires = parameters.getExpires();
      if (!ALGORITHM.equals(parameters.getAlg())
          || !tag.equals(parameters.getTag())
          || created == null
          || expires == null
          || !expires.isAfter(created)
          || expires.isAfter(created.plus(maximumAge))
          || created.isAfter(now.plus(clockSkew))
          || !expires.isAfter(now.minus(clockSkew))
          || created.isBefore(now.minus(maximumAge).minus(clockSkew)))
        throw new SecurityException("Signature profile or validity interval is invalid");
      String keyId = parameters.getKeyid(), nonce = parameters.getNonce();
      if (keyId == null
          || keyId.isBlank()
          || nonce == null
          || !UUID.fromString(nonce).toString().equals(nonce))
        throw new SecurityException("Signature key and nonce required");
      // Digest is computed over the exact bytes received, before JSON binding or decompression.
      if (!MessageDigest.isEqual(
          required(normalized, "content-digest")
              .getBytes(java.nio.charset.StandardCharsets.US_ASCII),
          digest(body).getBytes(java.nio.charset.StandardCharsets.US_ASCII)))
        throw new SecurityException("Request body does not match its signed digest");
      PublicKey key = trustedKeys.apply(keyId);
      requireKey(key);
      if (!base(method, target, normalized, metadata)
          .verify(
              (input, proof) -> {
                try {
                  var signature = signature();
                  signature.initVerify(key);
                  signature.update(input);
                  return signature.verify(proof);
                } catch (java.security.GeneralSecurityException failure) {
                  throw new java.security.SignatureException("HTTP verification failed");
                }
              },
              signatures.get("sig1"))) throw new SecurityException("Request signature is invalid");
      return new Verified(keyId, nonce, created, expires);
    } catch (Exception failure) {
      // Parsing/verification errors can contain signed headers, including bearer credentials.
      throw new SecurityException("HTTP request signature was refused");
    }
  }

  public record Verified(String keyId, String nonce, Instant createdAt, Instant expiresAt) {}

  private com.authlete.hms.SignatureBase base(
      String method, URI target, Map<String, String> headers, SignatureMetadata metadata)
      throws java.security.SignatureException {
    if (method == null
        || !method.matches("[A-Z]+")
        || target == null
        || !target.isAbsolute()
        || target.getHost() == null
        || target.getUserInfo() != null
        || target.getFragment() != null
        || !java.util.Set.of("http", "https").contains(target.getScheme()))
      throw new SecurityException("Unambiguous HTTP request target required");
    return new SignatureBaseBuilder(
            (ignored, component) ->
                switch (component.getComponentName()) {
                  case "@method" -> method;
                  case "@target-uri" -> target.toASCIIString();
                  default -> required(headers, component.getComponentName());
                })
        .build(metadata);
  }

  private Map<String, String> normalize(Map<String, List<String>> headers) {
    Map<String, String> normalized = new LinkedHashMap<>();
    headers.forEach(
        (name, values) -> {
          String lower = name.toLowerCase(Locale.ROOT);
          // Only covered fields and the signature dictionary participate in verification. Repeated
          // unsigned fields (for example Accept or Via) are valid HTTP and cannot alter the proof.
          if (!lower.equals("signature")
              && !lower.equals("signature-input")
              && components.stream()
                  .noneMatch(component -> component.getComponentName().equals(lower))) return;
          if (normalized.containsKey(lower) || values == null || values.size() != 1)
            throw new SecurityException("Duplicate or ambiguous HTTP headers");
          String value = values.getFirst();
          if (value == null || value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0)
            throw new SecurityException("Invalid HTTP header value");
          normalized.put(lower, value.strip());
        });
    return normalized;
  }

  private static String required(Map<String, String> headers, String name) {
    String value = headers.get(name);
    if (value == null || value.isBlank())
      throw new SecurityException("Required signed request header is absent");
    return value;
  }

  private static String digest(byte[] body) throws java.security.NoSuchAlgorithmException {
    return "sha-256=:"
        + Base64.getEncoder()
            .encodeToString(
                MessageDigest.getInstance("SHA-256").digest(Objects.requireNonNull(body)))
        + ":";
  }

  private static Signature signature() throws java.security.GeneralSecurityException {
    var signature = Signature.getInstance("RSASSA-PSS");
    signature.setParameter(PSS);
    return signature;
  }

  private static void requireKey(java.security.Key key) {
    if (!(key instanceof RSAKey rsa) || rsa.getModulus().bitLength() < 2048)
      throw new SecurityException("Trusted RSA signing key of at least 2048 bits required");
  }
}
