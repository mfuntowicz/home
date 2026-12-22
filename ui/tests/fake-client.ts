import type { HomeClient } from "../src/lib/api";

function unimplemented(): never {
  throw new Error("fake client method was not configured");
}

export function makeFakeClient(overrides: Partial<HomeClient> = {}): HomeClient {
  const base: HomeClient = {
    getAuthSession: unimplemented,
    enroll: unimplemented,
    login: unimplemented,
    recover: unimplemented,
    logout: unimplemented,
    revokeSessions: unimplemented,
    confirmLocator: unimplemented,
    async getSession() {
      return unimplemented();
    },
    async getSnapshot() {
      return unimplemented();
    },
    async postCommand() {
      return unimplemented();
    },
    async getCommand() {
      return unimplemented();
    },
    async getHistory() {
      return unimplemented();
    },
    async getDiscovery() {
      return unimplemented();
    },
    async startDiscoveryScan() {
      return unimplemented();
    },
    async startSetup() {
      return unimplemented();
    },
    async stepSetup() {
      return unimplemented();
    },
    async cancelSetup() {
      return unimplemented();
    },
    async ignoreCandidate() {
      return unimplemented();
    },
    async getInstances() {
      return unimplemented();
    },
    async patchInstance() {
      return unimplemented();
    },
    async getRules() {
      return unimplemented();
    },
    async putRule() {
      return unimplemented();
    },
    async deleteRule() {
      return unimplemented();
    },
    async getRemoteStatus() {
      return unimplemented();
    },
    async putRemotePolicy() {
      return unimplemented();
    },
    async startRemoteEnrollment() {
      return unimplemented();
    },
    async finishRemoteEnrollment() {
      return unimplemented();
    },
    async revokeRemoteGrant() {
      return unimplemented();
    },
    async setRemoteKillSwitch() {
      return unimplemented();
    },
    openEvents() {
      return { close() {} };
    },
  };
  return { ...base, ...overrides };
}
