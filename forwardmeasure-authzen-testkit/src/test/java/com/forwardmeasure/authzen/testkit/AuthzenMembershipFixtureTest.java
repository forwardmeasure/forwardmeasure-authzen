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
package com.forwardmeasure.authzen.testkit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.forwardmeasure.platform.api.JsonTrees;
import com.forwardmeasure.platform.identifiers.Did;
import com.forwardmeasure.platform.identifiers.TenantId;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@org.junit.jupiter.api.parallel.ResourceLock("java.net.ProxySelector.default")
class AuthzenMembershipFixtureTest {
  private static final ObjectMapper JSON = JsonTrees.mapper();

  @Test
  @Timeout(120)
  void membershipClientsReadWithoutWritingAndUserEnablementControlsRealLogin() throws Exception {
    try (var fixture = AuthzenKeycloakFixture.start();
        var http = HttpClient.newHttpClient()) {
      var did = Did.parse("did:fwmtest:tenant:membership-fixture");
      String organization = fixture.provisionOrganization("membership-fixture", did);
      fixture.grantOrganizationClientRole(organization, "reader");
      String user =
          fixture.createUser(
              "membership.person",
              "membership@example.test",
              "Member",
              "Person",
              "test-person-password");
      assertEquals(
          user,
          fixture.createUser(
              "membership.person",
              "membership@example.test",
              "Member",
              "Person",
              "test-person-password"));
      fixture.addUserToOrganization(organization, user, "reader", "extra-group");
      fixture.addUserToOrganization(organization, user, "reader", "extra-group");
      var actor =
          AuthzenFixtureIntegrationTest.actor(
              fixture.passwordToken("membership.person", "test-person-password"));
      assertEquals(TenantId.forDid(did), actor.tenantId());
      assertEquals(user, actor.actorId());
      assertEquals(organization, actor.organizationId());
      assertEquals(Set.of("reader"), actor.organizationRoles());

      fixture.createReadOnlyMembershipClient("membership-reader", "test-reader-secret");
      fixture.createReadOnlyMembershipClient("membership-reader", "test-reader-secret");
      String token = fixture.clientCredentialsToken("membership-reader", "test-reader-secret");
      String realm = "/admin/realms/" + AuthzenKeycloakFixture.REALM + "/";
      var users = request(fixture, http, token, "GET", realm + "users", null, 200);
      assertTrue(users.findValuesAsText("id").contains(user));
      var organizations = request(fixture, http, token, "GET", realm + "organizations", null, 200);
      assertTrue(organizations.findValuesAsText("id").contains(organization));
      request(
          fixture,
          http,
          token,
          "POST",
          realm + "users",
          Map.of("username", "forbidden-writer", "enabled", true),
          403);
      request(fixture, http, token, "DELETE", realm + "users/" + user, null, 403);

      fixture.setUserEnabled(user, false);
      assertFalse(
          request(fixture, http, token, "GET", realm + "users/" + user, null, 200)
              .path("enabled")
              .asBoolean());
      assertThrows(
          IllegalStateException.class,
          () -> fixture.passwordToken("membership.person", "test-person-password"));
      fixture.setUserEnabled(user, true);
      assertEquals(
          user,
          AuthzenFixtureIntegrationTest.actor(
                  fixture.passwordToken("membership.person", "test-person-password"))
              .actorId());
    }
  }

  @Test
  @Timeout(120)
  void invalidAudiencesAndContextConditionsFailWithSpecificValidationErrors() {
    try (var fixture = AuthzenKeycloakFixture.start()) {
      for (String audience : java.util.Arrays.asList(null, "", " \t ")) {
        var failure =
            assertThrows(
                IllegalArgumentException.class,
                () -> fixture.grantTokenAudience("missing-client", audience));
        assertEquals("audience must not be blank", failure.getMessage());
      }
      String org =
          fixture.provisionTenant(
              "context-validation", Did.parse("did:fwmtest:tenant:context-validation"), "reader");
      var empty =
          assertThrows(
              IllegalArgumentException.class,
              () ->
                  fixture.grantResourceAuthorizationWithContext(
                      org,
                      "fixture-resource",
                      "one",
                      "invalid-context",
                      "reader",
                      Set.of("fixture:read"),
                      Map.of()));
      assertEquals("A context condition is required", empty.getMessage());
      var nullClaim = new HashMap<String, String>();
      nullClaim.put(null, "required");
      var nullValue = new HashMap<String, String>();
      nullValue.put("investigation_id", null);
      for (var condition : List.of(nullClaim, Map.of("  ", "required"), nullValue)) {
        var failure =
            assertThrows(
                IllegalArgumentException.class,
                () ->
                    fixture.grantResourceAuthorizationWithContext(
                        org,
                        "fixture-resource",
                        "one",
                        "invalid-context",
                        "reader",
                        Set.of("fixture:read"),
                        condition));
        assertEquals("Context condition requires a claim and exact value", failure.getMessage());
      }
    }
  }

  private static JsonNode request(
      AuthzenKeycloakFixture fixture,
      HttpClient http,
      String token,
      String method,
      String path,
      Object payload,
      int expected)
      throws Exception {
    var request =
        HttpRequest.newBuilder(fixture.serverUri().resolve(path))
            .header("Authorization", "Bearer " + token)
            .header("Content-Type", "application/json")
            .method(
                method,
                payload == null
                    ? HttpRequest.BodyPublishers.noBody()
                    : HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(payload)))
            .build();
    var response = http.send(request, HttpResponse.BodyHandlers.ofString());
    assertEquals(expected, response.statusCode(), method + " " + path);
    return response.body().isBlank() ? JSON.createObjectNode() : JSON.readTree(response.body());
  }
}
