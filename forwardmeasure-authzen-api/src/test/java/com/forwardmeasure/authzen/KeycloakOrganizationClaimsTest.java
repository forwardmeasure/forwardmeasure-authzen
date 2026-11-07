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
package com.forwardmeasure.authzen;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Ported from forwardmeasure-openworkflow's real {@code KeycloakOrganizationClaimsTest} - same
 * claims shapes - with the one deliberate change this whole class made: asserts {@link
 * AuthenticationRequiredException}, not the origin's {@code SecurityException}.
 */
class KeycloakOrganizationClaimsTest {
  private static final String DID = "did:web:tenant-a.example.test";
  private static final String ID =
      com.forwardmeasure.platform.identifiers.TenantId.forDid(
              com.forwardmeasure.platform.identifiers.Did.parse(DID))
          .toString();
  private static final String ORGANIZATION_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";

  @Test
  void extractsOnlyRolesNestedUnderTheActiveOrganization() {
    var claims =
        Map.<String, Object>of(
            "sub", "actor-1",
            "resource_access", Map.of("my-client", Map.of("roles", Set.of("leaked"))),
            "organization",
                Map.of(
                    "tenant-a",
                    Map.of(
                        "id",
                        ORGANIZATION_ID,
                        "forwardmeasure.tenant-did",
                        Set.of(DID),
                        "resource_access",
                        Map.of("my-client", Map.of("roles", Set.of("some-role"))))));

    ActiveOrganization active = KeycloakOrganizationClaims.extract(claims, "my-client");

    assertEquals(ORGANIZATION_ID, active.organizationId());
    assertEquals(ID, active.tenantId().toString());
    assertEquals(Set.of("some-role"), active.organizationRoles());
  }

  @Test
  void rejectsAmbiguousOrMissingActiveOrganizations() {
    assertThrows(
        AuthenticationRequiredException.class,
        () ->
            KeycloakOrganizationClaims.extract(
                Map.of("sub", "actor", "organization", Map.of()), "my-client"));
    assertThrows(
        AuthenticationRequiredException.class,
        () ->
            KeycloakOrganizationClaims.extract(
                Map.of("sub", "actor", "organization", Map.of("a", Map.of(), "b", Map.of())),
                "my-client"));
  }

  /**
   * A member of the active Organization who holds no role there is authenticated with no roles, so
   * authorization denies (403) rather than authentication failing (401). Keycloak omits the
   * Organization's resource_access entirely for such a member.
   */
  @Test
  void aMemberWithNoOrganizationRolesHasAnEmptyRoleSet() {
    var noResourceAccess =
        Map.<String, Object>of(
            "sub", "actor-1",
            "resource_access", Map.of("my-client", Map.of("roles", Set.of("leaked"))),
            "organization",
                Map.of(
                    "tenant-a",
                    Map.of("id", ORGANIZATION_ID, "forwardmeasure.tenant-did", Set.of(DID))));
    var otherClientOnly =
        Map.<String, Object>of(
            "sub",
            "actor-1",
            "organization",
            Map.of(
                "tenant-a",
                Map.of(
                    "id",
                    ORGANIZATION_ID,
                    "forwardmeasure.tenant-did",
                    Set.of(DID),
                    "resource_access",
                    Map.of("other-client", Map.of("roles", Set.of("other-role"))))));

    assertEquals(
        Set.of(),
        KeycloakOrganizationClaims.extract(noResourceAccess, "my-client").organizationRoles());
    assertEquals(
        Set.of(),
        KeycloakOrganizationClaims.extract(otherClientOnly, "my-client").organizationRoles());
  }

  @Test
  void rejectsMalformedOrganizationRoleClaims() {
    for (Object resourceAccess :
        java.util.List.of(
            "not-a-map",
            Map.of("my-client", "not-a-map"),
            Map.of("my-client", Map.of("roles", "not-a-collection")),
            Map.of("my-client", Map.of()),
            Map.of("my-client", Map.of("roles", java.util.List.of(" "))))) {
      var claims =
          Map.<String, Object>of(
              "sub",
              "actor-1",
              "organization",
              Map.of(
                  "tenant-a",
                  Map.of(
                      "id",
                      ORGANIZATION_ID,
                      "forwardmeasure.tenant-did",
                      Set.of(DID),
                      "resource_access",
                      resourceAccess)));
      assertThrows(
          AuthenticationRequiredException.class,
          () -> KeycloakOrganizationClaims.extract(claims, "my-client"),
          resourceAccess.toString());
    }
  }

  @Test
  void requiresTheOrganizationDidAndIgnoresAnIndependentlySuppliedId() {
    var organization = new java.util.HashMap<String, Object>();
    organization.put("id", ORGANIZATION_ID);
    organization.put("forwardmeasure.tenant-id", java.util.UUID.randomUUID().toString());
    var claims =
        Map.<String, Object>of("sub", "actor", "organization", Map.of("alias", organization));
    assertThrows(
        AuthenticationRequiredException.class,
        () -> KeycloakOrganizationClaims.extract(claims, "my-client"));
    organization.put("forwardmeasure.tenant-did", DID);
    assertEquals(ID, KeycloakOrganizationClaims.extract(claims, "my-client").tenantId().toString());
    organization.put("forwardmeasure.tenant-did", Set.of(DID, "did:web:another.example.test"));
    assertThrows(
        AuthenticationRequiredException.class,
        () -> KeycloakOrganizationClaims.extract(claims, "my-client"));
    organization.put("forwardmeasure.tenant-did", "not-a-did");
    assertThrows(
        AuthenticationRequiredException.class,
        () -> KeycloakOrganizationClaims.extract(claims, "my-client"));
  }

  @Test
  void rejectsAMissingSubject() {
    assertThrows(
        AuthenticationRequiredException.class,
        () -> KeycloakOrganizationClaims.extract(Map.of(), "my-client"));
  }

  @Test
  void malformedIdentityCannotEstablishTenantRouting() {
    for (Object subject : java.util.List.of(42, " ")) {
      assertThrows(
          AuthenticationRequiredException.class,
          () -> KeycloakOrganizationClaims.extract(Map.of("sub", subject), "my-client"));
    }
    for (Object organization :
        java.util.List.of(
            "invalid",
            Map.of(42, Map.of()),
            Map.of(" ", Map.of()),
            Map.of("alias", "invalid"),
            Map.of("alias", Map.of("id", 42)),
            Map.of("alias", Map.of("id", " ")))) {
      assertThrows(
          AuthenticationRequiredException.class,
          () ->
              KeycloakOrganizationClaims.extract(
                  Map.of("sub", "actor", "organization", organization), "my-client"));
    }
  }

  @Test
  void malformedTenantAttributesAndNonTextRolesAreRejected() {
    for (Object did : java.util.List.of(" ", 42, java.util.List.of(), java.util.List.of(42))) {
      var claims =
          Map.<String, Object>of(
              "sub",
              "actor",
              "organization",
              Map.of("alias", Map.of("id", ORGANIZATION_ID, "forwardmeasure.tenant-did", did)));
      assertThrows(
          AuthenticationRequiredException.class,
          () -> KeycloakOrganizationClaims.extract(claims, "my-client"));
    }
    var claims =
        Map.<String, Object>of(
            "sub",
            "actor",
            "organization",
            Map.of(
                "alias",
                Map.of(
                    "id",
                    ORGANIZATION_ID,
                    "forwardmeasure.tenant-did",
                    DID,
                    "resource_access",
                    Map.of("my-client", Map.of("roles", java.util.List.of(42))))));
    assertThrows(
        AuthenticationRequiredException.class,
        () -> KeycloakOrganizationClaims.extract(claims, "my-client"));
  }
}
