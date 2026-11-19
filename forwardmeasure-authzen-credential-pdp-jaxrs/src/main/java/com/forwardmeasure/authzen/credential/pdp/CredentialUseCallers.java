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
package com.forwardmeasure.authzen.credential.pdp;

import java.util.Collection;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * The verified caller of the request being served, as its host's security reads it. The host
 * (Quarkus, Spring or Micronaut) verifies the bearer token's signature, issuer and audience; the
 * resource only checks the caller's realm roles.
 */
@FunctionalInterface
public interface CredentialUseCallers {
  /** A verified caller: its client or subject name, and its realm roles. */
  record Caller(String name, Set<String> realmRoles) {
    public Caller {
      if (name == null || name.isBlank()) name = "<unnamed>";
      realmRoles = Set.copyOf(Objects.requireNonNull(realmRoles, "realmRoles"));
    }

    /**
     * A caller from a verified token's claims: {@code azp} (else {@code sub}) and {@code
     * realm_access.roles}.
     */
    public static Caller fromClaims(Map<String, ?> claims) {
      Object name = claims.get("azp") != null ? claims.get("azp") : claims.get("sub");
      return new Caller(name == null ? null : name.toString(), realmRoles(claims));
    }

    private static Set<String> realmRoles(Map<String, ?> claims) {
      if (claims.get("realm_access") instanceof Map<?, ?> access
          && access.get("roles") instanceof Collection<?> roles)
        return Set.copyOf(roles.stream().filter(Objects::nonNull).map(Object::toString).toList());
      return Set.of();
    }
  }

  /** The current request's verified caller; empty when the request is unauthenticated. */
  Optional<Caller> current();
}
