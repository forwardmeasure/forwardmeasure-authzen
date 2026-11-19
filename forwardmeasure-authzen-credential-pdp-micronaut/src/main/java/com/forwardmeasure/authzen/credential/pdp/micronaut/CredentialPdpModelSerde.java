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
package com.forwardmeasure.authzen.credential.pdp.micronaut;

import com.forwardmeasure.authzen.credential.api.model.CredentialUseAction;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseActionProperties;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseContext;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseDecision;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseDecisionContext;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseDecisions;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseEvaluation;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseEvaluations;
import com.forwardmeasure.authzen.credential.api.model.DestinationOperationProperties;
import com.forwardmeasure.authzen.credential.api.model.DestinationOperationResource;
import com.forwardmeasure.authzen.credential.api.model.EvaluationsOptions;
import com.forwardmeasure.authzen.credential.api.model.OperationKind;
import com.forwardmeasure.authzen.credential.api.model.Problem;
import com.forwardmeasure.authzen.credential.api.model.WorkflowStepProperties;
import com.forwardmeasure.authzen.credential.api.model.WorkflowStepSubject;
import io.micronaut.serde.annotation.SerdeImport;

/**
 * Serde (Micronaut serialization) coverage for the PDP's generated models. Nested enums are listed
 * one by one: a model's own import does not cover them.
 */
@SerdeImport(CredentialUseEvaluation.class)
@SerdeImport(CredentialUseEvaluations.class)
@SerdeImport(EvaluationsOptions.class)
@SerdeImport(EvaluationsOptions.EvaluationsSemanticEnum.class)
@SerdeImport(WorkflowStepSubject.class)
@SerdeImport(WorkflowStepSubject.TypeEnum.class)
@SerdeImport(WorkflowStepProperties.class)
@SerdeImport(CredentialUseAction.class)
@SerdeImport(CredentialUseAction.NameEnum.class)
@SerdeImport(CredentialUseActionProperties.class)
@SerdeImport(com.forwardmeasure.authzen.credential.api.model.CredentialUse.class)
@SerdeImport(DestinationOperationResource.class)
@SerdeImport(OperationKind.class)
@SerdeImport(DestinationOperationProperties.class)
@SerdeImport(CredentialUseContext.class)
@SerdeImport(CredentialUseDecision.class)
@SerdeImport(CredentialUseDecisionContext.class)
@SerdeImport(CredentialUseDecisions.class)
@SerdeImport(Problem.class)
@SerdeImport(
    com.forwardmeasure.authzen.credential.api.model.CredentialUseContext.GovernedByEnum.class)
@SerdeImport(com.forwardmeasure.authzen.credential.api.model.SandboxCredentialScope.class)
@SerdeImport(
    com.forwardmeasure.authzen.credential.api.model.SandboxCredentialScope.AccessEnum.class)
@SerdeImport(com.forwardmeasure.authzen.credential.api.model.SandboxReadOperation.class)
@SerdeImport(com.forwardmeasure.authzen.credential.api.model.CredentialUsePolicyVersion.class)
@SerdeImport(com.forwardmeasure.authzen.credential.api.model.ApprovedCredentialUsePolicy.class)
@SerdeImport(com.forwardmeasure.authzen.credential.api.model.ApprovedCredentialUseRule.class)
@SerdeImport(com.forwardmeasure.authzen.credential.api.model.ApprovedOperation.class)
interface CredentialPdpModelSerde {}
