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
package com.forwardmeasure.authzen.credential.wire;

import com.forwardmeasure.authzen.credential.CredentialUseDecision;
import com.forwardmeasure.authzen.credential.CredentialUseQuestion;
import com.forwardmeasure.authzen.credential.DestinationOperation;
import com.forwardmeasure.authzen.credential.WorkflowStep;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseAction;
import com.forwardmeasure.authzen.credential.api.model.CredentialUseEvaluation;
import com.forwardmeasure.authzen.credential.api.model.DestinationOperationProperties;
import com.forwardmeasure.authzen.credential.api.model.DestinationOperationResource;
import com.forwardmeasure.authzen.credential.api.model.WorkflowStepProperties;
import com.forwardmeasure.authzen.credential.api.model.WorkflowStepSubject;
import org.mapstruct.Mapper;
import org.mapstruct.Mapping;
import org.mapstruct.ReportingPolicy;
import org.mapstruct.factory.Mappers;

/**
 * Maps a credential-use question and its decision to and from the PDP's generated AuthZEN wire
 * models. The subject and resource ids are derived ({@link WorkflowStep#subjectId()}, {@link
 * DestinationOperation#resourceId()}); {@link CredentialUseWire} checks that a received request's
 * ids agree with its properties.
 */
@Mapper(unmappedTargetPolicy = ReportingPolicy.ERROR, unmappedSourcePolicy = ReportingPolicy.IGNORE)
public interface CredentialUseWireMapper {
  CredentialUseWireMapper INSTANCE = Mappers.getMapper(CredentialUseWireMapper.class);

  @Mapping(target = "subject", source = "step")
  @Mapping(target = "action", source = "question")
  @Mapping(target = "resource", source = "operation")
  // Who governs the question, and the sandbox scopes, are set by CredentialUseWire.
  @Mapping(target = "context.tenantId", source = "tenantId")
  @Mapping(target = "context.governedBy", ignore = true)
  @Mapping(target = "context.sandboxCredentialScopes", ignore = true)
  @Mapping(target = "context.removeSandboxCredentialScopesItem", ignore = true)
  CredentialUseEvaluation toEvaluation(CredentialUseQuestion question);

  @Mapping(target = "type", constant = "WORKFLOW_STEP")
  @Mapping(target = "id", expression = "java(step.subjectId())")
  @Mapping(target = "properties", source = "step")
  WorkflowStepSubject toSubject(WorkflowStep step);

  WorkflowStepProperties toStepProperties(WorkflowStep step);

  @Mapping(target = "name", constant = "CREDENTIAL_USE")
  @Mapping(target = "properties.credential", source = "credential")
  @Mapping(target = "properties.use", source = "use")
  CredentialUseAction toAction(CredentialUseQuestion question);

  @Mapping(target = "type", source = "kind")
  @Mapping(target = "id", expression = "java(operation.resourceId())")
  @Mapping(target = "properties", source = "operation")
  DestinationOperationResource toResource(DestinationOperation operation);

  // The generated model's list mutators read as properties; the list itself is mapped.
  @Mapping(target = "removeQueryParametersItem", ignore = true)
  DestinationOperationProperties toOperationProperties(DestinationOperation operation);

  @Mapping(target = "tenantId", source = "context.tenantId")
  @Mapping(target = "step", source = "subject.properties")
  @Mapping(target = "credential", source = "action.properties.credential")
  @Mapping(target = "use", source = "action.properties.use")
  @Mapping(target = "operation", source = "resource")
  @Mapping(target = "sandbox", expression = "java(java.util.Optional.empty())")
  CredentialUseQuestion toQuestion(CredentialUseEvaluation evaluation);

  WorkflowStep toStep(WorkflowStepProperties properties);

  @Mapping(target = "kind", source = "type")
  @Mapping(target = "bundle", source = "properties.bundle")
  @Mapping(target = "document", source = "properties.document")
  @Mapping(target = "documentSha256", source = "properties.documentSha256")
  @Mapping(target = "operationId", source = "properties.operationId")
  @Mapping(target = "method", source = "properties.method")
  @Mapping(target = "pathTemplate", source = "properties.pathTemplate")
  @Mapping(target = "queryParameters", source = "properties.queryParameters")
  DestinationOperation toOperation(DestinationOperationResource resource);

  @Mapping(target = "decision", source = "decision.permitted")
  @Mapping(target = "context.reason", source = "decision.reason")
  @Mapping(target = "context.policyVersion", source = "policyVersion")
  com.forwardmeasure.authzen.credential.api.model.CredentialUseDecision toWireDecision(
      CredentialUseDecision decision, String policyVersion);

  @Mapping(target = "permitted", source = "decision")
  @Mapping(target = "reason", source = "context.reason")
  @Mapping(target = "policyVersion", source = "context.policyVersion")
  CredentialUseDecision toDecision(
      com.forwardmeasure.authzen.credential.api.model.CredentialUseDecision decision);
}
