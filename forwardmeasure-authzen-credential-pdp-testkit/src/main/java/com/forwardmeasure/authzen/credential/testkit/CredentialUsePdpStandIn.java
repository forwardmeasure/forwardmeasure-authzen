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
package com.forwardmeasure.authzen.credential.testkit;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.forwardmeasure.authzen.credential.CredentialUseEvaluator;
import com.forwardmeasure.authzen.credential.CredentialUsePolicySet;
import com.forwardmeasure.authzen.credential.CredentialUseQuestion;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseDecisions;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseEvaluation;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseEvaluations;
import com.forwardmeasure.authzen.credential.client.ApiClient;
import com.forwardmeasure.authzen.credential.wire.CredentialUseWire;
import com.forwardmeasure.authzen.credential.wire.CredentialUseWireMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * The credential-use PDP for a test that runs a service which asks it (definition management at
 * publication, an operation adapter at run time): the real evaluator over the policy documents the
 * test gives, behind the AuthZEN evaluation and evaluations endpoints on loopback, answering with
 * the generated wire models and echoing X-Request-ID, and the PDP's policy-version and
 * approved-rule reads. {@link #replacePolicies} deploys other policies, as a revocation does. It is
 * not a container and boots no framework. It does not verify bearer tokens (the PDP service's own
 * tests do): it records each question it was asked, so a test can check what was asked.
 */
public final class CredentialUsePdpStandIn implements AutoCloseable {
  private final ObjectMapper json = new ApiClient().getObjectMapper();
  private volatile CredentialUseEvaluator evaluator;
  private final Map<String, String> bundles;
  private final HttpServer server;
  private final List<CredentialUseQuestion> asked = new CopyOnWriteArrayList<>();

  /**
   * @param policies the policy documents to decide with
   * @param bundles every bundle alias they name, mapped to its workflow namespace
   */
  public CredentialUsePdpStandIn(
      List<CredentialUsePolicySet.Document> policies, Map<String, String> bundles) {
    this.bundles = Map.copyOf(bundles);
    this.evaluator = new CredentialUseEvaluator(CredentialUsePolicySet.read(policies, bundles));
    try {
      server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    } catch (IOException failure) {
      throw new UncheckedIOException("Cannot start the credential-use PDP stand-in", failure);
    }
    server.createContext("/access/v1/evaluations", this::evaluations);
    server.createContext("/access/v1/evaluation", this::evaluation);
    server.createContext("/credential-use/v1/policy-version", this::policyVersion);
    server.createContext("/credential-use/v1/workflows/", this::approvedPolicy);
    server.start();
  }

  /** Where the stand-in listens: the PDP base URL a service is configured with. */
  public URI url() {
    return URI.create("http://127.0.0.1:" + server.getAddress().getPort());
  }

  /** Decides with these policies from now on, as deploying a revocation does. */
  public void replacePolicies(List<CredentialUsePolicySet.Document> policies) {
    evaluator = new CredentialUseEvaluator(CredentialUsePolicySet.read(policies, bundles));
  }

  /** The version of the policies it decides with now. */
  public String policyVersion() {
    return evaluator.policyVersion();
  }

  /** Every question asked so far, in order. */
  public List<CredentialUseQuestion> asked() {
    return List.copyOf(asked);
  }

  private void evaluations(HttpExchange exchange) throws IOException {
    var request = json.readValue(exchange.getRequestBody(), CredentialUseEvaluations.class);
    var questions = request.getEvaluations().stream().map(CredentialUseWire::question).toList();
    asked.addAll(questions);
    var answer =
        new CredentialUseDecisions()
            .evaluations(
                evaluator.decide(questions).stream()
                    .map(
                        decision ->
                            CredentialUseWireMapper.INSTANCE.toWireDecision(
                                decision, evaluator.policyVersion()))
                    .toList());
    respond(exchange, json.writeValueAsBytes(answer));
  }

  private void evaluation(HttpExchange exchange) throws IOException {
    var request = json.readValue(exchange.getRequestBody(), CredentialUseEvaluation.class);
    var question = CredentialUseWire.question(request);
    asked.add(question);
    respond(
        exchange,
        json.writeValueAsBytes(
            CredentialUseWireMapper.INSTANCE.toWireDecision(
                evaluator.evaluate(question), evaluator.policyVersion())));
  }

  private void policyVersion(HttpExchange exchange) throws IOException {
    respond(
        exchange,
        json.writeValueAsBytes(
            new com.forwardmeasure.authzen.credential.api.model.CredentialUsePolicyVersion()
                .policyVersion(evaluator.policyVersion())));
  }

  private void approvedPolicy(HttpExchange exchange) throws IOException {
    String path = exchange.getRequestURI().getPath();
    String workflow =
        path.substring(
            "/credential-use/v1/workflows/".length(), path.length() - "/policy".length());
    var approved = evaluator.policies().approved(workflow);
    if (approved.isEmpty()) {
      String requestId = exchange.getRequestHeaders().getFirst("X-Request-ID");
      if (requestId != null) exchange.getResponseHeaders().add("X-Request-ID", requestId);
      byte[] problem =
          json.writeValueAsBytes(
              new com.forwardmeasure.authzen.credential.api.model.Problem()
                  .type(URI.create("about:blank"))
                  .title("No Approved Credential-Use Policy")
                  .status(404)
                  .detail("No approved credential-use policy governs workflow " + workflow));
      exchange.getResponseHeaders().add("Content-Type", "application/problem+json");
      exchange.sendResponseHeaders(404, problem.length);
      exchange.getResponseBody().write(problem);
      exchange.close();
      return;
    }
    var body =
        new com.forwardmeasure.authzen.credential.api.model.ApprovedCredentialUsePolicy()
            .workflowName(workflow)
            .policyVersion(approved.get().policyVersion())
            .regenerate(approved.get().regenerate());
    for (var rule : approved.get().rules())
      body.addRulesItem(
          new com.forwardmeasure.authzen.credential.api.model.ApprovedCredentialUseRule()
              .stepName(rule.stepName())
              .credential(rule.credential())
              .use(
                  com.forwardmeasure.authzen.credential.api.model.CredentialUse.valueOf(
                      rule.use().name()))
              .operation(
                  new com.forwardmeasure.authzen.credential.api.model.ApprovedOperation()
                      .bundle(rule.bundle())
                      .document(rule.document())
                      .operationId(rule.operationId())));
    respond(exchange, json.writeValueAsBytes(body));
  }

  private static void respond(HttpExchange exchange, byte[] body) throws IOException {
    String requestId = exchange.getRequestHeaders().getFirst("X-Request-ID");
    if (requestId != null) exchange.getResponseHeaders().add("X-Request-ID", requestId);
    exchange.getResponseHeaders().add("Content-Type", "application/json");
    exchange.sendResponseHeaders(200, body.length);
    exchange.getResponseBody().write(body);
    exchange.close();
  }

  @Override
  public void close() {
    server.stop(0);
  }
}
