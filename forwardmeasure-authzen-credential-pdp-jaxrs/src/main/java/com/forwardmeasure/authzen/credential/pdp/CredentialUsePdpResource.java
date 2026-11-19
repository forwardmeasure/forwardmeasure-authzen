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

import com.forwardmeasure.authzen.credential.CredentialUseDecision;
import com.forwardmeasure.authzen.credential.CredentialUseEvaluator;
import com.forwardmeasure.authzen.credential.CredentialUseQuestion;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseDecisions;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseEvaluation;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseEvaluations;
import com.forwardmeasure.authzen.credential.api.model.Problem;
import com.forwardmeasure.authzen.credential.api.server.AccessEvaluationApi;
import com.forwardmeasure.authzen.credential.wire.CredentialUseWire;
import com.forwardmeasure.authzen.credential.wire.CredentialUseWireMapper;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.core.Response;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The credential-use PDP: AuthZEN 1.0 evaluation and evaluations (execute_all) over the products'
 * policies. Only a caller whose verified token carries the realm role {@value #EVALUATOR_ROLE} may
 * ask (OpenWorkflow's definition management at publication and its operation adapters at run time).
 * Every response echoes X-Request-ID; a malformed question is a 400 naming what is wrong.
 *
 * <p>{@code @Path} is on the class as well as the generated interface: every host (RESTEasy
 * Reactive, Jersey, Micronaut's JAX-RS bridge) finds a resource by its own class's {@code @Path}.
 */
@Path("/access/v1")
public class CredentialUsePdpResource implements AccessEvaluationApi {
  /** The realm role a caller needs to ask credential-use questions. */
  public static final String EVALUATOR_ROLE = "credential-use-evaluator";

  private static final Logger LOG = LoggerFactory.getLogger(CredentialUsePdpResource.class);
  private static final CredentialUseWireMapper MAPPER = CredentialUseWireMapper.INSTANCE;
  private static final String PROBLEM_JSON = "application/problem+json";

  private final CredentialUseEvaluator evaluator;
  private final CredentialUseCallers callers;

  public CredentialUsePdpResource(CredentialUseEvaluator evaluator, CredentialUseCallers callers) {
    this.evaluator = Objects.requireNonNull(evaluator, "evaluator");
    this.callers = Objects.requireNonNull(callers, "callers");
  }

  @Override
  public Response evaluateCredentialUse(UUID requestId, CredentialUseEvaluation evaluation) {
    Response refused = refusal(requestId);
    if (refused != null) return refused;
    try {
      CredentialUseQuestion question = CredentialUseWire.question(evaluation);
      CredentialUseDecision decision = evaluator.evaluate(question);
      return ok(requestId, MAPPER.toWireDecision(decision, evaluator.policyVersion()));
    } catch (IllegalArgumentException | NullPointerException malformed) {
      return malformed(requestId, malformed);
    }
  }

  @Override
  public Response evaluateCredentialUses(UUID requestId, CredentialUseEvaluations evaluations) {
    Response refused = refusal(requestId);
    if (refused != null) return refused;
    try {
      List<CredentialUseQuestion> questions = new ArrayList<>();
      for (CredentialUseEvaluation evaluation : evaluations.getEvaluations())
        questions.add(CredentialUseWire.question(evaluation));
      var decisions =
          evaluator.decide(questions).stream()
              .map(decision -> MAPPER.toWireDecision(decision, evaluator.policyVersion()))
              .toList();
      return ok(requestId, new CredentialUseDecisions().evaluations(decisions));
    } catch (IllegalArgumentException | NullPointerException malformed) {
      return malformed(requestId, malformed);
    }
  }

  /** A 401 or 403 when the caller may not ask; null when it may. */
  private Response refusal(UUID requestId) {
    var caller = callers.current();
    if (caller.isEmpty()) {
      LOG.warn("Credential-use question {} refused: the request is not authenticated", requestId);
      return problem(requestId, Response.Status.UNAUTHORIZED, "Authentication required", null);
    }
    if (!caller.get().realmRoles().contains(EVALUATOR_ROLE)) {
      LOG.warn(
          "Credential-use question {} refused: caller {} does not hold the realm role {}",
          requestId,
          caller.get().name(),
          EVALUATOR_ROLE);
      return problem(
          requestId,
          Response.Status.FORBIDDEN,
          "Caller May Not Ask Credential-Use Questions",
          "The caller's token does not carry the realm role " + EVALUATOR_ROLE);
    }
    return null;
  }

  private static Response ok(UUID requestId, Object body) {
    return Response.ok(body).header("X-Request-ID", requestId.toString()).build();
  }

  private static Response malformed(UUID requestId, RuntimeException malformed) {
    LOG.warn("Credential-use question {} is malformed: {}", requestId, malformed.getMessage());
    return problem(
        requestId,
        Response.Status.BAD_REQUEST,
        "Malformed Credential-Use Question",
        malformed.getMessage() == null ? malformed.getClass().getName() : malformed.getMessage());
  }

  private static Response problem(
      UUID requestId, Response.Status status, String title, String detail) {
    Problem problem =
        new Problem()
            .type(URI.create("about:blank"))
            .title(title)
            .status(status.getStatusCode())
            .detail(detail);
    var response = Response.status(status).type(PROBLEM_JSON).entity(problem);
    if (requestId != null) response.header("X-Request-ID", requestId.toString());
    return response.build();
  }
}
