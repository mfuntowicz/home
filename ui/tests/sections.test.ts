import { describe, expect, test } from "bun:test";
import {
  localRemoteAdminVisible,
  summarizeSession,
  visibleSections,
} from "../src/lib/sections";

describe("session projection visibility", () => {
  test("local sessions expose local administration and advertised features", () => {
    const features = ["local_ui", "owner_setup", "rules", "history"];
    expect(visibleSections(features).map((section) => section.id)).toEqual([
      "rooms",
      "discovery",
      "rules",
      "activity",
      "connectivity",
    ]);
    expect(summarizeSession(features)).toEqual({
      localSession: true,
      canSetup: true,
      canDiscover: true,
      canAdminInstances: true,
      canUseRules: true,
      canUseHistory: true,
      remoteControlAdvertised: false,
    });
  });

  test("remote projection hides discovery, setup and local administration", () => {
    const features = ["rules", "history"];
    const sections = visibleSections(features);
    expect(sections.map((section) => section.id)).toEqual([
      "rooms",
      "rules",
      "activity",
      "connectivity",
    ]);
    expect(sections.some((section) => section.localAdmin)).toBe(false);
    expect(sections.some((section) => section.id === "discovery")).toBe(false);
    expect(summarizeSession(features)).toEqual({
      localSession: false,
      canSetup: false,
      canDiscover: false,
      canAdminInstances: false,
      canUseRules: true,
      canUseHistory: true,
      remoteControlAdvertised: false,
    });
  });

  test("stray local admin features never appear in a remote projection", () => {
    const sections = visibleSections(["owner_setup", "discovery"]);
    expect(sections.map((section) => section.id)).toEqual([
      "rooms",
      "connectivity",
    ]);
    expect(summarizeSession(["owner_setup", "discovery"])).toEqual({
      localSession: false,
      canSetup: false,
      canDiscover: false,
      canAdminInstances: false,
      canUseRules: false,
      canUseHistory: false,
      remoteControlAdvertised: false,
    });
  });

  test("remote control status only comes from advertised session features", () => {
    expect(summarizeSession(["remote_control"]).remoteControlAdvertised).toBe(
      true,
    );
    expect(summarizeSession([]).remoteControlAdvertised).toBe(false);
  });

  test("remote administration is visible only for a local session", () => {
    expect(
      localRemoteAdminVisible(["local_ui", "owner_setup", "rules", "history"]),
    ).toBe(true);
    expect(localRemoteAdminVisible(["remote_control"])).toBe(false);
    expect(localRemoteAdminVisible(["remote_view"])).toBe(false);
    expect(localRemoteAdminVisible(["owner_setup"])).toBe(false);
    expect(localRemoteAdminVisible([])).toBe(false);
  });
});
