export type SectionId =
  | "rooms"
  | "discovery"
  | "rules"
  | "activity"
  | "connectivity";

export interface Section {
  id: SectionId;
  label: string;
  localAdmin: boolean;
}

/**
 * Local discovery, setup, and instance administration are only rendered when
 * the server session advertises `local_ui`. The remote projection never
 * exposes these local admin features even if a stray feature string arrives.
 */
export function visibleSections(features: readonly string[]): Section[] {
  const sections: Section[] = [
    { id: "rooms", label: "Rooms", localAdmin: false },
  ];
  const localSession = features.includes("local_ui");
  if (localSession) {
    sections.push({ id: "discovery", label: "Discovery", localAdmin: true });
  }
  if (features.includes("rules")) {
    sections.push({ id: "rules", label: "Rules", localAdmin: false });
  }
  if (features.includes("history")) {
    sections.push({ id: "activity", label: "Activity", localAdmin: false });
  }
  sections.push({ id: "connectivity", label: "Connectivity", localAdmin: false });
  return sections;
}

export interface SessionProjection {
  localSession: boolean;
  canSetup: boolean;
  canDiscover: boolean;
  canAdminInstances: boolean;
  canUseRules: boolean;
  canUseHistory: boolean;
  remoteControlAdvertised: boolean;
}

export function summarizeSession(features: readonly string[]): SessionProjection {
  const localSession = features.includes("local_ui");
  return {
    localSession,
    canSetup: localSession && features.includes("owner_setup"),
    canDiscover: localSession,
    canAdminInstances: localSession,
    canUseRules: features.includes("rules"),
    canUseHistory: features.includes("history"),
    remoteControlAdvertised: features.includes("remote_control"),
  };
}

export function localRemoteAdminVisible(features: readonly string[]): boolean {
  return features.includes("local_ui");
}
