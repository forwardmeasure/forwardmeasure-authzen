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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.forwardmeasure.authzen.AuthorizationUnavailableException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class CachingCredentialUseDecisionsTest {
  private static final Duration TTL = Duration.ofMinutes(5);
  private static final Duration VERSION_CHECK = Duration.ofSeconds(5);
  private static final String CLAIM_STEP = "claim";

  /** A clock the test moves. */
  private static final class MovingClock extends Clock {
    private Instant now = Instant.parse("2026-11-19T08:00:00Z");

    void advance(Duration by) {
      now = now.plus(by);
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }

  /**
   * A decision source counting the questions it is asked: it permits the steps it grants, under a
   * version that a revocation changes; it can be made unreachable.
   */
  private static final class CountingSource
      implements CredentialUseDecisions, CredentialUsePolicies {
    private java.util.Set<String> granted = java.util.Set.of(CLAIM_STEP, "candidates");
    private String version = "v1";
    boolean versionUnreadable;

    /** A revocation: the claim grant is gone, under a new active version. */
    void revokeClaim() {
      granted = java.util.Set.of("candidates");
      version = "v2";
    }

    @Override
    public String version() {
      if (versionUnreadable) throw new AuthorizationUnavailableException("engine is unreachable");
      return version;
    }

    @Override
    public java.util.Optional<ApprovedPolicy> approved(UUID tenantId, String workflowName) {
      return java.util.Optional.empty();
    }

    final List<List<CredentialUseQuestion>> asked = new ArrayList<>();
    boolean unreachable;
    boolean answersShort;

    @Override
    public List<CredentialUseDecision> decide(List<CredentialUseQuestion> questions) {
      asked.add(List.copyOf(questions));
      if (unreachable) throw new AuthorizationUnavailableException("engine is unreachable");
      List<CredentialUseDecision> decisions = new ArrayList<>();
      for (CredentialUseQuestion question : questions)
        decisions.add(
            granted.contains(question.step().stepName())
                    && question.credential().equals("selfsame-service")
                ? CredentialUseDecision.permit(version)
                : CredentialUseDecision.deny(version, "No grant for " + question.describe()));
      return answersShort ? decisions.subList(0, decisions.size() - 1) : decisions;
    }
  }

  private static CredentialUseQuestion claim(String stepName) {
    return new CredentialUseQuestion(
        UUID.fromString("3f1b8a52-6c0e-4c4f-9a43-1d2b9e8f7a10"),
        new WorkflowStep(
            "forwardmeasure-agent-ensemble-selfsame",
            "forwardmeasure-agent-ensemble-selfsame-entity-resolution",
            UUID.fromString("6b0c6f0e-2a8e-4f4e-8f69-0d2e4b8f1a10"),
            UUID.fromString("0d6f0f3a-6a43-4c5b-9a2b-3f3b8f6c2f11"),
            "a".repeat(64),
            stepName,
            "/do/0/" + stepName),
        "selfsame-service",
        CredentialUse.AUTHENTICATION,
        new DestinationOperation(
            OperationKind.OPENAPI_OPERATION,
            "forwardmeasure-agent-ensemble-selfsame",
            "selfsame.openapi.yaml",
            "b".repeat(64),
            "claimResolutionRunCandidate",
            "POST",
            "/runs/{run_id}/candidates/{candidate_id}/claim",
            List.of()));
  }

  private final MovingClock clock = new MovingClock();
  private final CountingSource source = new CountingSource();
  private final CachingCredentialUseDecisions cache =
      new CachingCredentialUseDecisions(source, TTL, 100, clock, source, VERSION_CHECK);

  @Test
  void answersFromTheCacheWithinTheTimeToLive() {
    var claim = claim(CLAIM_STEP);

    assertTrue(cache.decide(claim).permitted());
    clock.advance(VERSION_CHECK.minusSeconds(1));
    assertTrue(cache.decide(claim).permitted());

    assertEquals(List.of(List.of(claim)), source.asked);
  }

  @Test
  void asksAgainOnceTheTimeToLiveHasPassed() {
    var claim = claim(CLAIM_STEP);

    cache.decide(claim);
    clock.advance(TTL);
    cache.decide(claim);

    assertEquals(2, source.asked.size());
  }

  @Test
  void asksOnlyForTheQuestionsItDoesNotHoldAndKeepsTheOrder() {
    var cached = claim(CLAIM_STEP);
    var fresh = claim("candidates");
    cache.decide(cached);

    var decisions = cache.decide(List.of(fresh, cached, fresh));

    assertEquals(List.of(List.of(cached), List.of(fresh)), source.asked);
    assertEquals(3, decisions.size());
  }

  @Test
  void cachesDenialsToo() {
    var claim = claim(CLAIM_STEP);
    var denied =
        new CredentialUseQuestion(
            claim.tenantId(), claim.step(), "selfsame-admin", claim.use(), claim.operation());
    // Within one version-check interval, so only the time to live and the version decide.

    assertEquals(false, cache.decide(denied).permitted());
    assertEquals(false, cache.decide(denied).permitted());
    assertEquals(1, source.asked.size());
  }

  @Test
  void failsClosedWhenTheSourceIsUnreachableAndTheDecisionHasExpired() {
    var claim = claim(CLAIM_STEP);
    cache.decide(claim);
    clock.advance(TTL.plusSeconds(1));
    source.unreachable = true;

    assertThrows(AuthorizationUnavailableException.class, () -> cache.decide(claim));
    // The expired decision was not used in place of an answer: the source was asked again.
    assertEquals(2, source.asked.size());
  }

  @Test
  void failsClosedWhenTheSourceAnswersTooFewDecisions() {
    source.answersShort = true;
    var claim = claim(CLAIM_STEP);

    var failure = assertThrows(AuthorizationUnavailableException.class, () -> cache.decide(claim));

    assertEquals(
        "Credential-use decision source answered 0 decisions for 1 questions",
        failure.getMessage());
    // Nothing was cached from the unusable answer.
    source.answersShort = false;
    assertSame(true, cache.decide(claim).permitted());
    assertEquals(2, source.asked.size());
  }

  @Test
  void refusesAMissingOrNonPositiveTimeToLive() {
    assertThrows(
        IllegalArgumentException.class,
        () ->
            new CachingCredentialUseDecisions(
                source, Duration.ZERO, 100, clock, source, VERSION_CHECK));
    assertThrows(
        IllegalArgumentException.class,
        () -> new CachingCredentialUseDecisions(source, TTL, 0, clock, source, VERSION_CHECK));
    assertThrows(
        IllegalArgumentException.class,
        () -> new CachingCredentialUseDecisions(source, TTL, 100, clock, source, Duration.ZERO));
  }

  /**
   * A revoked rule takes effect without any workflow being republished, within one version check
   * (seconds), not at the time to live: the PDP's policy version changes, and every cached decision
   * is dropped.
   */
  @Test
  void aRevokedRuleTakesEffectAtTheNextVersionCheckNotAtExpiry() {
    var claim = claim(CLAIM_STEP);
    assertTrue(cache.decide(claim).permitted());

    // The claim grant is revoked: its ruleset gets a new active version without it.
    source.revokeClaim();
    clock.advance(VERSION_CHECK);

    var decision = cache.decide(claim);
    assertEquals(false, decision.permitted());
    assertTrue(clock.instant().isBefore(Instant.parse("2026-11-19T08:00:00Z").plus(TTL)));
    assertEquals(2, source.asked.size());
  }

  @Test
  void failsClosedAndDropsEveryDecisionWhenThePolicyVersionCannotBeRead() {
    var claim = claim(CLAIM_STEP);
    cache.decide(claim);
    clock.advance(VERSION_CHECK);
    source.versionUnreadable = true;

    assertThrows(AuthorizationUnavailableException.class, () -> cache.decide(claim));
    source.versionUnreadable = false;
    cache.decide(claim);
    // The decision cached before the failed check was not used again.
    assertEquals(2, source.asked.size());
  }
}
