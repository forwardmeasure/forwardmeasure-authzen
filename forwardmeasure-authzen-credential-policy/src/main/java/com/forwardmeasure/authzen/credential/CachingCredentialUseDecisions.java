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

import com.forwardmeasure.authzen.AuthorizationUnavailableException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The enforcement point's decision cache: decisions per workflow revision, step, credential, use
 * and operation (and tenant), each kept for a bounded time. It fails closed: when the source cannot
 * answer, the failure propagates and no expired decision is ever used in its place. Denials are
 * cached like permits, so a misconfigured step cannot flood the PDP.
 *
 * <p>Revocation takes effect within seconds, not at expiry: at most every {@code
 * versionCheckInterval} the cache asks the policy source for its version, and drops every cached
 * decision when it changed. When the version cannot be read the cache is dropped and the failure
 * propagates, so a decision is never used past a version check that failed.
 */
public final class CachingCredentialUseDecisions implements CredentialUseDecisions {
  private final CredentialUseDecisions source;
  private final Duration timeToLive;
  private final int maximumEntries;
  private final Clock clock;
  private final CredentialUsePolicies versions;
  private final Duration versionCheckInterval;
  private final ReentrantLock versionLock = new ReentrantLock();
  private String knownVersion = "";
  private Instant versionCheckedAt = Instant.MIN;
  private final ConcurrentHashMap<CredentialUseQuestion, Cached> cache = new ConcurrentHashMap<>();

  private record Cached(CredentialUseDecision decision, Instant expiresAt) {}

  /**
   * @param timeToLive how long a decision is used without asking again; required and positive
   * @param maximumEntries the most decisions held; required and positive
   * @param versions where the current policy version is read
   * @param versionCheckInterval how often, at most, the version is read; required and positive
   */
  public CachingCredentialUseDecisions(
      CredentialUseDecisions source,
      Duration timeToLive,
      int maximumEntries,
      Clock clock,
      CredentialUsePolicies versions,
      Duration versionCheckInterval) {
    this.source = Objects.requireNonNull(source, "source");
    this.timeToLive = Objects.requireNonNull(timeToLive, "timeToLive");
    if (timeToLive.isNegative() || timeToLive.isZero())
      throw new IllegalArgumentException("Credential-use decision time to live must be positive");
    if (maximumEntries < 1)
      throw new IllegalArgumentException("Credential-use decision cache size must be positive");
    this.maximumEntries = maximumEntries;
    this.clock = Objects.requireNonNull(clock, "clock");
    this.versions = Objects.requireNonNull(versions, "versions");
    this.versionCheckInterval =
        Objects.requireNonNull(versionCheckInterval, "versionCheckInterval");
    if (versionCheckInterval.isNegative() || versionCheckInterval.isZero())
      throw new IllegalArgumentException("Credential-use policy version check must be positive");
  }

  /** Drops every cached decision when the policy version changed since it was last read. */
  private void checkVersion(Instant now) {
    versionLock.lock();
    try {
      if (now.isBefore(versionCheckedAt.plus(versionCheckInterval))) return;
      String current;
      try {
        current = versions.version();
      } catch (RuntimeException unreadable) {
        cache.clear();
        knownVersion = "";
        throw unreadable instanceof AuthorizationUnavailableException unavailable
            ? unavailable
            : new AuthorizationUnavailableException(
                "The credential-use policy version cannot be read", unreadable);
      }
      if (!current.equals(knownVersion)) {
        cache.clear();
        knownVersion = current;
      }
      versionCheckedAt = now;
    } finally {
      versionLock.unlock();
    }
  }

  @Override
  public List<CredentialUseDecision> decide(List<CredentialUseQuestion> questions) {
    List<CredentialUseQuestion> asked = List.copyOf(questions);
    Instant now = clock.instant();
    checkVersion(now);
    Map<CredentialUseQuestion, CredentialUseDecision> known = new LinkedHashMap<>();
    List<CredentialUseQuestion> missing = new ArrayList<>();
    for (CredentialUseQuestion question : asked) {
      Cached cached = cache.get(question);
      if (cached != null
          && cached.expiresAt().isAfter(now)
          && cached.decision().policyVersion().equals(knownVersion))
        known.put(question, cached.decision());
      else if (!known.containsKey(question) && !missing.contains(question)) missing.add(question);
    }
    if (!missing.isEmpty()) {
      // Fail closed: a source failure propagates; nothing expired stands in for it.
      List<CredentialUseDecision> answered = source.decide(missing);
      if (answered == null || answered.size() != missing.size())
        throw new AuthorizationUnavailableException(
            "Credential-use decision source answered "
                + (answered == null ? "nothing" : answered.size() + " decisions")
                + " for "
                + missing.size()
                + " questions");
      Instant expiresAt = now.plus(timeToLive);
      evictIfFull(now, missing.size());
      for (int index = 0; index < missing.size(); index++) {
        CredentialUseDecision decision =
            Objects.requireNonNull(answered.get(index), "Credential-use decision");
        known.put(missing.get(index), decision);
        cache.put(missing.get(index), new Cached(decision, expiresAt));
      }
    }
    return asked.stream().map(known::get).toList();
  }

  private void evictIfFull(Instant now, int adding) {
    if (cache.size() + adding <= maximumEntries) return;
    cache.entrySet().removeIf(entry -> !entry.getValue().expiresAt().isAfter(now));
    if (cache.size() + adding > maximumEntries) cache.clear();
  }
}
