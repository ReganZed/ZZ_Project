export type Item = {
  title: string;
  url: string;
  summary: string;
  platform: string;
  published: number;
  severity: number;
  topic: number;
  role: string;
  evidence: string;
  action: string;
  reason: string;
};
export type Card = {
  id: number;
  src: string;
  title: string;
  evidence: string;
  role: string;
  zh?: string;
  topic: number;
  severity: number;
  platform: string;
  published: number;
  changed: number;
  star: number;
  seen: number;
  version: number;
  reports: number;
  codes: number;
};
export type Detail = {
  id: number;
  src: string;
  item: Item;
  star: number;
  first: number;
  changed: number;
  ai?: {
    headline_zh: string;
    claims: { text: string; evidence_ids: string[]; kind: string }[];
    assessment_zh: string;
    action_zh: string;
    conflicts: string[];
  };
  reports: {
    title: string;
    excerpt: string;
    src: string;
    url: string;
    published: number;
  }[];
  codes: { cve: string; exploited: number; score?: string }[];
  related: { id: number; title: string; cve?: string }[];
  history: { v: number; stamp: number; change: string; snapshot: Item }[];
};
export type Config = {
  interval: number;
  notify: boolean;
  alerts: boolean;
  autostart: boolean;
  light: boolean;
  endpoint: string;
  model: string;
  deep_model: string;
  cap: number;
  deep_cap: number;
  in_price: number;
  out_price: number;
  budget: number;
  monthly: number;
  auto_ai: boolean;
  share: string[];
};
export type Source = {
  name: string;
  group: string;
  id: string;
  enabled: number;
  attempt: number;
  ok: number;
  latest: number;
  next: number;
  count: number;
  err: string;
  note: string;
  bytes: number;
  minutes: number;
  url: string;
};
export type Brief = {
  day: number;
  created: number;
  cutoff: number;
  report: {
    total: number;
    urgent: number;
    ai: number;
    gaps: { id: string }[];
    late: boolean;
    items: {
      id: number;
      src: string;
      title: string;
      change: string;
      action: string;
    }[];
  };
};
export type View = {
  events: Card[];
  total: number;
  stats: {
    total: number;
    today: number;
    major: number;
    ai: number;
    stars: number;
    unread: number;
  };
  time: number;
  day: number;
  config: Config;
  running: boolean;
  pending: string[];
  analyzing: boolean;
  hasKey: boolean;
  briefs: Brief[];
  notices: {
    id: string;
    title: string;
    body: string;
    stamp: number;
    state: string;
  }[];
  sources: Source[];
  coverage: { day: number; n: number; bytes: number }[];
  trend: { d: number; platform: string; n: number }[];
  usage: {
    calls: number;
    deep: number;
    cost: number;
    tin: number;
    tout: number;
  };
  month: number;
  aiStatus: string;
  focus: {
    id: number;
    src: string;
    title: string;
    severity: number;
    topic: number;
    changed: number;
  }[];
};
