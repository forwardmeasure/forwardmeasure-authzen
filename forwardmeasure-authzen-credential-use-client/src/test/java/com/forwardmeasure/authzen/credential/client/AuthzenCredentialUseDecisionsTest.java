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
package com.forwardmeasure.authzen.credential.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.forwardmeasure.authzen.AuthorizationUnavailableException;
import com.forwardmeasure.authzen.credential.CredentialUse;
import com.forwardmeasure.authzen.credential.CredentialUseDecision;
import com.forwardmeasure.authzen.credential.CredentialUseEvaluator;
import com.forwardmeasure.authzen.credential.CredentialUsePolicySet;
import com.forwardmeasure.authzen.credential.CredentialUseQuestion;
import com.forwardmeasure.authzen.credential.DestinationOperation;
import com.forwardmeasure.authzen.credential.OperationKind;
import com.forwardmeasure.authzen.credential.WorkflowStep;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseEvaluations;
import com.forwardmeasure.authzen.credential.client.api.AccessEvaluationApi;
import com.forwardmeasure.authzen.credential.wire.CredentialUseWire;
import com.forwardmeasure.authzen.credential.wire.CredentialUseWireMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The client against an in-process HTTP stand-in for the PDP (the JDK's own server on loopback: no
 * container, no framework) that decides with the real evaluator and answers with the generated
 * models. Each case breaks one part of the answer and expects the client to fail closed.
 */
class AuthzenCredentialUseDecisionsTest {
  private static final String NAMESPACE = "forwardmeasure-agent-ensemble-selfsame";
  private static final UUID TENANT = UUID.fromString("3f1b8a52-6c0e-4c4f-9a43-1d2b9e8f7a10");

  private enum Fault {
    NONE,
    NO_ECHO,
    UNAVAILABLE,
    SHORT_ANSWER
  }

  private final CredentialUseEvaluator evaluator =
      new CredentialUseEvaluator(
          CredentialUsePolicySet.read(
              List.of(
                  new CredentialUsePolicySet.Document(
                      "entity-resolution.yaml", resource("entity-resolution.yaml"))),
              java.util.Map.of("selfsame", NAMESPACE)));
  private final ApiClient client = new ApiClient();
  private HttpServer server;
  private volatile Fault fault = Fault.NONE;
  private volatile String bearer;

  @BeforeEach
  void startStandIn() throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/access/v1/evaluations", this::answer);
    server.start();
    client.setBasePath("http://127.0.0.1:" + server.getAddress().getPort());
    client.setBearerToken("pdp-test-token");
  }

  @AfterEach
  void stopStandIn() {
    server.stop(0);
  }

  private void answer(HttpExchange exchange) throws IOException {
    bearer = exchange.getRequestHeaders().getFirst("Authorization");
    String requestId = exchange.getRequestHeaders().getFirst("X-Request-ID");
    var request =
        client
            .getObjectMapper()
            .readValue(exchange.getRequestBody(), CredentialUseEvaluations.class);
    var questions = request.getEvaluations().stream().map(CredentialUseWire::question).toList();
    var decisions = evaluator.decide(questions);
    if (fault == Fault.SHORT_ANSWER) decisions = decisions.subList(0, decisions.size() - 1);
    var answer =
        new com.forwardmeasure.authzen.credential.api.model.CredentialUseDecisions()
            .evaluations(
                decisions.stream()
                    .map(
                        decision ->
                            CredentialUseWireMapper.INSTANCE.toWireDecision(
                                decision, evaluator.policyVersion()))
                    .toList());
    byte[] body = client.getObjectMapper().writeValueAsBytes(answer);
    if (fault != Fault.NO_ECHO) exchange.getResponseHeaders().add("X-Request-ID", requestId);
    exchange.getResponseHeaders().add("Content-Type", "application/json");
    exchange.sendResponseHeaders(fault == Fault.UNAVAILABLE ? 503 : 200, body.length);
    exchange.getResponseBody().write(body);
    exchange.close();
  }

  private AuthzenCredentialUseDecisions decisions() {
    return new AuthzenCredentialUseDecisions(new AccessEvaluationApi(client));
  }

  @Test
  void asksOneBatchAndReturnsEachDecisionInOrder() {
    var permitted = question("claimResolutionRunCandidate", "selfsame-service");
    var denied = question("claimResolutionRunCandidate", "selfsame-admin");

    var answered = decisions().decide(List.of(permitted, denied));

    assertEquals(2, answered.size());
    assertEquals(CredentialUseDecision.permit(evaluator.policyVersion()), answered.get(0));
    assertFalse(answered.get(1).permitted());
    assertTrue(
        answered.get(1).reason().contains("does not let step claim use credential selfsame-admin"));
    assertEquals("Bearer pdp-test-token", bearer);
  }

  @Test
  void failsClosedWithoutTheRequestIdEcho() {
    fault = Fault.NO_ECHO;

    var failure =
        assertThrows(
            AuthorizationUnavailableException.class,
            () -> decisions().decide(question("claimResolutionRunCandidate", "selfsame-service")));

    assertTrue(failure.getMessage().startsWith("Credential-use PDP did not echo X-Request-ID"));
  }

  @Test
  void failsClosedOnAnythingButHttp200() {
    fault = Fault.UNAVAILABLE;

    var failure =
        assertThrows(
            AuthorizationUnavailableException.class,
            () -> decisions().decide(question("claimResolutionRunCandidate", "selfsame-service")));

    assertTrue(failure.getMessage().endsWith("with HTTP 503"), failure.getMessage());
  }

  @Test
  void failsClosedWhenTheAnswerHasTooFewDecisions() {
    fault = Fault.SHORT_ANSWER;

    assertThrows(
        AuthorizationUnavailableException.class,
        () ->
            decisions()
                .decide(
                    List.of(
                        question("claimResolutionRunCandidate", "selfsame-service"),
                        question("listResolutionRunCandidates", "selfsame-service"))));
  }

  @Test
  void refusesAnEvaluationWhoseIdsDisagreeWithItsProperties() {
    var evaluation =
        CredentialUseWireMapper.INSTANCE.toEvaluation(
            question("claimResolutionRunCandidate", "selfsame-service"));
    evaluation.getSubject().setId(UUID.randomUUID() + "#other");

    var refused =
        assertThrows(IllegalArgumentException.class, () -> CredentialUseWire.question(evaluation));

    assertTrue(refused.getMessage().contains("is not the step its properties name"));
  }

  private static CredentialUseQuestion question(String operationId, String credential) {
    return new CredentialUseQuestion(
        TENANT,
        new WorkflowStep(
            NAMESPACE,
            NAMESPACE + "-entity-resolution",
            UUID.fromString("6b0c6f0e-2a8e-4f4e-8f69-0d2e4b8f1a10"),
            UUID.fromString("0d6f0f3a-6a43-4c5b-9a2b-3f3b8f6c2f11"),
            "a".repeat(64),
            "claim",
            "/do/2/claim/function/0/" + operationId + "/try/0/request"),
        credential,
        CredentialUse.AUTHENTICATION,
        new DestinationOperation(
            OperationKind.OPENAPI_OPERATION,
            NAMESPACE,
            "selfsame.openapi.yaml",
            "b".repeat(64),
            operationId,
            "POST",
            "/runs/{run_id}/candidates/{candidate_id}/claim",
            List.of()));
  }

  private static String resource(String name) {
    try (InputStream in =
        AuthzenCredentialUseDecisionsTest.class.getResourceAsStream("/credential-policy/" + name)) {
      return new String(in.readAllBytes(), StandardCharsets.UTF_8);
    } catch (IOException failure) {
      throw new IllegalStateException(failure);
    }
  }
}
