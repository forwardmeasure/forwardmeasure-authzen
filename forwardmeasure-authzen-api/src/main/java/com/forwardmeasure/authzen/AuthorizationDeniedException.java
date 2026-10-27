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

import java.util.UUID;

/** The caller is authenticated but not entitled to this action on this resource. */
public final class AuthorizationDeniedException extends RuntimeException {
  private static final long serialVersionUID = 1L;

  public AuthorizationDeniedException(UUID correlationId) {
    super("Authorization denied; correlationId=" + correlationId);
  }

  public AuthorizationDeniedException(UUID correlationId, Throwable cause) {
    super("Authorization denied; correlationId=" + correlationId, cause);
  }
}
