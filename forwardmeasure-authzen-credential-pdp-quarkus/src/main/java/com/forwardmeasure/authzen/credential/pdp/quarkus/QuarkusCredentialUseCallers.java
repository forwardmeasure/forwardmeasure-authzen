/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements. See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.forwardmeasure.authzen.credential.pdp.quarkus;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.forwardmeasure.authzen.credential.pdp.CredentialUseCallers;
import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import java.io.IOException;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import org.eclipse.microprofile.jwt.JsonWebToken;
import org.jboss.logging.Logger;

/**
 * The verified caller, from quarkus-oidc: it has verified the bearer token before the request
 * reaches the resource; the payload is decoded here whole so {@code realm_access} keeps its JSON
 * shape, as the platform-operations Quarkus binding does.
 */
@RequestScoped
public class QuarkusCredentialUseCallers implements CredentialUseCallers {
  private static final Logger LOG = Logger.getLogger(QuarkusCredentialUseCallers.class);

  @Inject JsonWebToken token;

  @Inject ObjectMapper json;

  @Override
  public Optional<Caller> current() {
    String raw = token == null ? null : token.getRawToken();
    if (raw == null || raw.isBlank()) return Optional.empty();
    String[] segments = raw.split("\\.");
    if (segments.length != 3) return Optional.empty();
    try {
      Map<String, Object> claims =
          json.readValue(Base64.getUrlDecoder().decode(segments[1]), new TypeReference<>() {});
      return Optional.of(Caller.fromClaims(claims));
    } catch (IOException | IllegalArgumentException unreadable) {
      // Never the token: only that its claims could not be read, and what happens instead.
      LOG.warnf(
          "A bearer token's claims could not be read (%s); the request has no caller",
          unreadable.getClass().getName());
      return Optional.empty();
    }
  }
}
