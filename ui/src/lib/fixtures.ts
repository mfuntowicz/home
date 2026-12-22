/**
 * The TypeScript fixture client loads the repository's normative protocol/v1
 * fixtures directly instead of maintaining local copies.
 */
import type { ApiErrorBody } from "./types";
import {
  validateApiErrorBody,
  validateCommandRequest,
  validateCommandResponse,
  validateDiscoveryResponse,
  validateDiscoveryScanRequest,
  validateDiscoveryScanResponse,
  validateHistoryQuery,
  validateHistoryResponse,
  validateIgnoreRequest,
  validateIgnoreResponse,
  validateInstancePatchRequest,
  validateInstanceResponse,
  validateInstancesResponse,
  validateLocatorConfirmRequest,
  validateLocatorConfirmResponse,
  validateRule,
  validateRuleDeleteRequest,
  validateRuleDeleteResponse,
  validateRulePutRequest,
  validateRulePutResponse,
  validateRulesResponse,
  validateSessionResponse,
  validateSetupCancelResponse,
  validateSetupRequest,
  validateSetupResponse,
  validateSetupStepRequest,
  validateSnapshotResponse,
  validateSseEvent,
} from "./validate";

import commandRequestFixture from "../../../protocol/v1/api/valid/command-request.json";
import commandsResponseFixture from "../../../protocol/v1/api/valid/commands-response.json";
import discoveryResponseFixture from "../../../protocol/v1/api/valid/discovery-response.json";
import discoveryScanRequestFixture from "../../../protocol/v1/api/valid/discovery-scan-request.json";
import discoveryScanResponseFixture from "../../../protocol/v1/api/valid/discovery-scan-response.json";
import error400Fixture from "../../../protocol/v1/api/valid/error-400.json";
import error401Fixture from "../../../protocol/v1/api/valid/error-401.json";
import error403Fixture from "../../../protocol/v1/api/valid/error-403.json";
import error409Fixture from "../../../protocol/v1/api/valid/error-409.json";
import error422Fixture from "../../../protocol/v1/api/valid/error-422.json";
import error429Fixture from "../../../protocol/v1/api/valid/error-429.json";
import error503Fixture from "../../../protocol/v1/api/valid/error-503.json";
import eventsAvailabilityFixture from "../../../protocol/v1/api/valid/events-availability.json";
import eventsCommandResultFixture from "../../../protocol/v1/api/valid/events-command-result.json";
import eventsDeltaFixture from "../../../protocol/v1/api/valid/events-delta.json";
import eventsResyncFixture from "../../../protocol/v1/api/valid/events-resync.json";
import historyQueryFixture from "../../../protocol/v1/api/valid/history-query.json";
import historyResponseFixture from "../../../protocol/v1/api/valid/history-response.json";
import ignoreRequestFixture from "../../../protocol/v1/api/valid/ignore-request.json";
import ignoreResponseFixture from "../../../protocol/v1/api/valid/ignore-response.json";
import instancePatchRequestFixture from "../../../protocol/v1/api/valid/instance-patch-request.json";
import instancePatchResponseFixture from "../../../protocol/v1/api/valid/instance-patch-response.json";
import instancesResponseFixture from "../../../protocol/v1/api/valid/instances-response.json";
import locatorConfirmRequestFixture from "../../../protocol/v1/api/valid/locator-confirm-request.json";
import locatorConfirmResponseFixture from "../../../protocol/v1/api/valid/locator-confirm-response.json";
import ruleDeleteRequestFixture from "../../../protocol/v1/api/valid/rule-delete-request.json";
import ruleDeleteResponseFixture from "../../../protocol/v1/api/valid/rule-delete-response.json";
import rulePutRequestFixture from "../../../protocol/v1/api/valid/rule-put-request.json";
import rulePutResponseFixture from "../../../protocol/v1/api/valid/rule-put-response.json";
import rulesResponseFixture from "../../../protocol/v1/api/valid/rules-response.json";
import sessionResponseFixture from "../../../protocol/v1/api/valid/session-response.json";
import setupCancelResponseFixture from "../../../protocol/v1/api/valid/setup-cancel-response.json";
import setupRequestFixture from "../../../protocol/v1/api/valid/setup-request.json";
import setupResponseFixture from "../../../protocol/v1/api/valid/setup-response.json";
import setupStepRequestFixture from "../../../protocol/v1/api/valid/setup-step-request.json";
import setupTypedFormResponseFixture from "../../../protocol/v1/api/valid/setup-typed-form-response.json";
import snapshotResponseFixture from "../../../protocol/v1/api/valid/snapshot-response.json";
import ruleFixture from "../../../protocol/v1/rules/valid/hall-evening.json";

const errorFixtures: Record<number, ApiErrorBody> = {
  400: validateApiErrorBody(error400Fixture),
  401: validateApiErrorBody(error401Fixture),
  403: validateApiErrorBody(error403Fixture),
  409: validateApiErrorBody(error409Fixture),
  422: validateApiErrorBody(error422Fixture),
  429: validateApiErrorBody(error429Fixture),
  503: validateApiErrorBody(error503Fixture),
};

export const protocolFixtures = {
  session: validateSessionResponse(sessionResponseFixture),
  snapshot: validateSnapshotResponse(snapshotResponseFixture),
  commandRequest: validateCommandRequest(commandRequestFixture),
  commandResponse: validateCommandResponse(commandsResponseFixture),
  errors: errorFixtures,
  discovery: validateDiscoveryResponse(discoveryResponseFixture),
  discoveryScanRequest: validateDiscoveryScanRequest(discoveryScanRequestFixture),
  discoveryScanResponse: validateDiscoveryScanResponse(discoveryScanResponseFixture),
  events: [
    validateSseEvent(eventsDeltaFixture),
    validateSseEvent(eventsCommandResultFixture),
    validateSseEvent(eventsAvailabilityFixture),
    validateSseEvent(eventsResyncFixture),
  ],
  historyQuery: validateHistoryQuery(historyQueryFixture),
  history: validateHistoryResponse(historyResponseFixture),
  ignoreRequest: validateIgnoreRequest(ignoreRequestFixture),
  ignoreResponse: validateIgnoreResponse(ignoreResponseFixture),
  instancePatchRequest: validateInstancePatchRequest(instancePatchRequestFixture),
  instancePatchResponse: validateInstanceResponse(instancePatchResponseFixture),
  instances: validateInstancesResponse(instancesResponseFixture),
  locatorConfirmRequest: validateLocatorConfirmRequest(locatorConfirmRequestFixture),
  locatorConfirmResponse: validateLocatorConfirmResponse(locatorConfirmResponseFixture),
  ruleDeleteRequest: validateRuleDeleteRequest(ruleDeleteRequestFixture),
  ruleDeleteResponse: validateRuleDeleteResponse(ruleDeleteResponseFixture),
  rulePutRequest: validateRulePutRequest(rulePutRequestFixture),
  rulePutResponse: validateRulePutResponse(rulePutResponseFixture),
  rules: validateRulesResponse(rulesResponseFixture),
  rule: validateRule(ruleFixture),
  setupRequest: validateSetupRequest(setupRequestFixture),
  setupResponse: validateSetupResponse(setupResponseFixture),
  setupTypedFormResponse: validateSetupResponse(setupTypedFormResponseFixture),
  setupStepRequest: validateSetupStepRequest(setupStepRequestFixture),
  setupCancelResponse: validateSetupCancelResponse(setupCancelResponseFixture),
} as const;
