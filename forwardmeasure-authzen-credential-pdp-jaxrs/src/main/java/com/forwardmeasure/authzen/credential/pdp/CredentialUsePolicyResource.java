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

import com.forwardmeasure.authzen.credential.CredentialUseEvaluator;
import com.forwardmeasure.authzen.credential.api.model.ApprovedCredentialUsePolicy;
import com.forwardmeasure.authzen.credential.api.model.ApprovedCredentialUseRule;
import com.forwardmeasure.authzen.credential.api.model.ApprovedOperation;
import com.forwardmeasure.authzen.credential.api.model.CredentialUse;
import com.forwardmeasure.authzen.credential.api.model.CredentialUsePolicyVersion;
import com.forwardmeasure.authzen.credential.api.server.CredentialUsePolicyApi;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.core.Response;
import java.util.Objects;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The credential-use PDP's own reads of its approved rules: the policy version enforcement points
 * drop their cached decisions on, and one workflow's approved rules, which publication compares
 * with the workflow's derived calls in both directions. The same callers as the AuthZEN API, with
 * the same realm role.
 */
@Path("/credential-use/v1")
public class CredentialUsePolicyResource implements CredentialUsePolicyApi {
  private static final Logger LOG = LoggerFactory.getLogger(CredentialUsePolicyResource.class);

  private final CredentialUseEvaluator evaluator;
  private final CredentialUsePdpResource access;

  public CredentialUsePolicyResource(
      CredentialUseEvaluator evaluator, CredentialUseCallers callers) {
    this.evaluator = Objects.requireNonNull(evaluator, "evaluator");
    this.access = new CredentialUsePdpResource(evaluator, callers);
  }

  @Override
  public Response getCredentialUsePolicyVersion(UUID requestId) {
    Response refused = access.refusal(requestId);
    if (refused != null) return refused;
    return CredentialUsePdpResource.ok(
        requestId, new CredentialUsePolicyVersion().policyVersion(evaluator.policyVersion()));
  }

  @Override
  public Response getApprovedCredentialUsePolicy(UUID requestId, String workflowName) {
    Response refused = access.refusal(requestId);
    if (refused != null) return refused;
    var approved = evaluator.policies().approved(workflowName);
    if (approved.isEmpty()) {
      LOG.info(
          "Approved credential-use policy of {} asked for (request {}): none governs it",
          workflowName,
          requestId);
      return CredentialUsePdpResource.problem(
          requestId,
          Response.Status.NOT_FOUND,
          "No Approved Credential-Use Policy",
          "No approved credential-use policy governs workflow " + workflowName);
    }
    var body =
        new ApprovedCredentialUsePolicy()
            .workflowName(workflowName)
            .policyVersion(approved.get().policyVersion())
            .regenerate(approved.get().regenerate());
    for (var rule : approved.get().rules())
      body.addRulesItem(
          new ApprovedCredentialUseRule()
              .stepName(rule.stepName())
              .credential(rule.credential())
              .use(CredentialUse.valueOf(rule.use().name()))
              .operation(
                  new ApprovedOperation()
                      .bundle(rule.bundle())
                      .document(rule.document())
                      .operationId(rule.operationId())));
    return CredentialUsePdpResource.ok(requestId, body);
  }
}
