import test from "node:test";
import assert from "node:assert/strict";
import {
  splitSecret,
  reconstructSecret,
  refreshShares,
  randomFieldElement,
  computeWegmanCarterMac,
  verifyWegmanCarterMac,
  createDemoRegistry,
  GlobalNetworkSimulator,
} from "../index.js";

test("Shamir 3-of-5 Secret Sharing reconstructs exact secret and supports Proactive Refresh", () => {
  const secret = randomFieldElement();
  const shares = splitSecret(secret, 5, 3);
  assert.equal(shares.length, 5);
  assert.equal(reconstructSecret([shares[0], shares[2], shares[4]]), secret);

  const refreshed = refreshShares(shares, 3);
  assert.notEqual(refreshed[0].yHex, shares[0].yHex);
  assert.equal(reconstructSecret([refreshed[0], refreshed[1], refreshed[2]]), secret);
  assert.notEqual(reconstructSecret([shares[0], refreshed[1], refreshed[2]]), secret);
});

test("Wegman-Carter MAC verifies authentic messages and rejects tampered messages", () => {
  const a = randomFieldElement();
  const b = randomFieldElement();
  const msg = JSON.stringify({ action: "TRANSFER", property: "123 Maple St", to: "elena" });
  const tag = computeWegmanCarterMac(msg, a, b);
  assert.equal(verifyWegmanCarterMac(msg, a, b, tag), true);
  assert.equal(verifyWegmanCarterMac(msg.replace("elena", "attacker"), a, b, tag), false);
});

test("Atomic House Sale settles instantly by default, revokes Seller, and supports opt-in Time-Lock", () => {
  const registry = createDemoRegistry();
  const sale = registry.initiateTransfer({
    propertyId: "PROP-HOUSE-123",
    sellerId: "granny",
    buyerId: "elena",
    salePriceUsd: 850000,
  });
  assert.equal(sale.ok, true);
  assert.equal(sale.status, "COMPLETED");
  assert.equal(sale.property.ownerId, "elena");

  const retry = registry.initiateTransfer({
    propertyId: "PROP-HOUSE-123",
    sellerId: "granny",
    buyerId: "marcus",
    salePriceUsd: 1,
  });
  assert.equal(retry.ok, false);
  assert.equal(retry.bft.approvals, 0);

  const locked = registry.initiateTransfer({
    propertyId: "PROP-HOUSE-123",
    sellerId: "elena",
    buyerId: "marcus",
    salePriceUsd: 900000,
    forceTimeLock: true,
  });
  assert.equal(locked.status, "PENDING_TIMELOCK");
  assert.equal(registry.finalizeTransfer(locked.transfer.transferId).property.ownerId, "marcus");
});

test("Per-node OTP pools are independent and replay/spoof/minority-hack attacks are defeated", () => {
  const registry = createDemoRegistry();
  registry.initiateTransfer({
    propertyId: "PROP-CAR-1967",
    sellerId: "granny",
    buyerId: "elena",
    salePriceUsd: 65000,
  });
  assert.equal(registry.simulateReplayAttack("granny").attackBlocked, true);
  assert.equal(registry.simulateSpoofedNodeAttack().attackBlocked, true);

  registry.cluster.setNodeCompromised("node-tokyo", true);
  const underAttack = registry.initiateTransfer({
    propertyId: "PROP-CAR-1967",
    sellerId: "elena",
    buyerId: "marcus",
    salePriceUsd: 70000,
  });
  assert.equal(underAttack.ok, true);
  assert.equal(underAttack.property.ownerId, "marcus");

  const z0 = registry.cluster.nodes[0].userOtpPools.get("granny").slices[0];
  const t0 = registry.cluster.nodes[1].userOtpPools.get("granny").slices[0];
  assert.notEqual(z0.a, t0.a);
  assert.notEqual(z0.padHex, t0.padHex);
});

test("1,000-Node Global Simulator survives continent seizure & OS zero-day and fail-safe halts on black swan", () => {
  const sim = new GlobalNetworkSimulator();
  assert.equal(sim.applyScenario({ type: "REGION_SEIZURE", target: "na" }).consensusSafe, true);
  assert.equal(sim.applyScenario({ type: "OS_ZERO_DAY", target: "Hardened Linux" }).consensusSafe, true);
  const bs = sim.applyScenario({ type: "COMBINED_BLACK_SWAN" });
  assert.equal(bs.consensusSafe, false);
  assert.equal(bs.secrecySafe, true);
});

test("Session Login burns 1 Master ID-OTP, runs actions, refreshes batch with remaining code, and wipes on logout", () => {
  const registry = createDemoRegistry();
  const loginRes = registry.loginSession("granny", 10);
  assert.equal(loginRes.ok, true);
  assert.equal(loginRes.session.codesRemaining, 10);
  assert.equal(registry.getRemainingOtps("granny"), 99);

  // Perform 2 actions -> 8 codes remaining
  assert.equal(registry.performSessionAction("granny", "Buy $5 Coffee").ok, true);
  assert.equal(registry.performSessionAction("granny", "Send Private Text").ok, true);
  assert.equal(registry.activeSessions.get("granny").codesRemaining, 8);

  // Refresh session batch using a remaining code -> back to 10 fresh codes without burning another Master OTP!
  const refRes = registry.refreshSessionBatch("granny", 10);
  assert.equal(refRes.ok, true);
  assert.equal(refRes.session.codesRemaining, 10);
  assert.equal(refRes.session.refreshCount, 1);
  assert.equal(registry.getRemainingOtps("granny"), 99);

  // Logout wipes all remaining ephemeral session codes
  const outRes = registry.logoutSession("granny");
  assert.equal(outRes.wipedCodes, 10);
  assert.equal(registry.activeSessions.get("granny"), undefined);
});
