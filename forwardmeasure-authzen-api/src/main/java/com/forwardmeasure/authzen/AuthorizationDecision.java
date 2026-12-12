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

import com.forwardmeasure.platform.typeddata.PassThrough;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;

/** Ported verbatim from forwardmeasure-openworkflow's real {@code AuthorizationDecision}. */
public record AuthorizationDecision(
    boolean permitted,
    UUID correlationId,
    @PassThrough("Decision context returned by the external policy decision point")
        Map<String, Object> context) {
  public AuthorizationDecision {
    if (correlationId == null) {
      throw new IllegalArgumentException("correlationId must not be null");
    }
    context = Map.copyOf(Objects.requireNonNull(context, "context"));
  }
}
