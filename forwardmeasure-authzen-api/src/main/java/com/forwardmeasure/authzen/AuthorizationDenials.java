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
package com.forwardmeasure.authzen;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The server-side record of a denied authorization. The caller sees only "Authorization denied" and
 * a correlation id; an operator must be able to see which actor was refused which action on which
 * resource, and the reason the policy decision point gave, or a refusal cannot be diagnosed.
 *
 * <p>Logged: the actor, tenant, organization and its roles, the action's scope, the resource's type
 * and id, the request's context, and the decision's context. Not logged: resource properties, which
 * may carry user data.
 */
final class AuthorizationDenials {
  private static final Logger LOG = LoggerFactory.getLogger(AuthorizationDenials.class);

  private AuthorizationDenials() {}

  static void record(AuthorizationRequest request, AuthorizationDecision decision) {
    if (LOG.isWarnEnabled()) LOG.warn(describe(request, decision));
  }

  static String describe(AuthorizationRequest request, AuthorizationDecision decision) {
    ActiveOrganization actor = request.organization();
    return "Authorization denied: actor "
        + actor.actorId()
        + " (tenant "
        + actor.tenantId()
        + ", organization "
        + actor.organizationId()
        + ", roles "
        + actor.organizationRoles()
        + ") for "
        + request.action().scope()
        + " on "
        + request.resource().type()
        + ":"
        + request.resource().id()
        + "; request context "
        + request.context()
        + "; decision context "
        + decision.context()
        + "; correlationId="
        + request.correlationId();
  }
}
