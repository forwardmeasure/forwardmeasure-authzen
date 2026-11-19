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
package com.forwardmeasure.authzen.credential;

import java.util.Arrays;

/** The kind of destination operation a credential is used for: the AuthZEN resource type. */
public enum OperationKind {
  /** An operation of an OpenAPI document, named by its {@code operationId}. */
  OPENAPI_OPERATION("openapi_operation"),
  /** A gRPC method, named {@code package.Service/Method}. */
  GRPC_METHOD("grpc_method");

  private final String resourceType;

  OperationKind(String resourceType) {
    this.resourceType = resourceType;
  }

  /** The AuthZEN resource {@code type} on the wire. */
  public String resourceType() {
    return resourceType;
  }

  /**
   * @throws IllegalArgumentException naming the value when it is no known resource type
   */
  public static OperationKind fromResourceType(String value) {
    return Arrays.stream(values())
        .filter(kind -> kind.resourceType.equals(value))
        .findFirst()
        .orElseThrow(
            () -> new IllegalArgumentException("Unknown credential-use resource type: " + value));
  }
}
