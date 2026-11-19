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

/**
 * What a workflow step uses a credential for. Each value is one {@code credential:use} purpose a
 * policy rule names; the wire value is the constant's name, as in today's workflow credential
 * grants.
 */
public enum CredentialUse {
  /** The credential authenticates the step's call to the operation. */
  AUTHENTICATION,
  /** The credential reads a recorded outcome back; only a GET operation qualifies. */
  RECORDED_OUTCOME_READ
}
