// One card per product and fixing release: Chrome ships 7 CVEs in one update, and the customer
// does one thing about them. Each CVE stays its own story; the card lists them.
type GroupedCard = {
  cveId: string;
  headline: string;
  productName: string | null;
  badges: { isExploited: boolean };
  severity: { cvssScore: number | null; fixedVersions: string[] };
  exposure: { exposedDevices: number };
  links: { nvd: string };
};

// Product name and first fixed version both come from NVD; a story without either stays alone.
const groupKey = (card: GroupedCard): string => {
  const [fix] = card.severity.fixedVersions;
  return card.productName && fix ? `${card.productName}\n${fix}` : card.cveId;
};

// The lead is the riskiest member, so the card's badges and exposure show the worst case.
const byRisk = (one: GroupedCard, other: GroupedCard): number =>
  Number(other.badges.isExploited) - Number(one.badges.isExploited) ||
  (other.severity.cvssScore ?? 0) - (one.severity.cvssScore ?? 0) ||
  other.exposure.exposedDevices - one.exposure.exposedDevices;

// Groups keep the feed order of their first member (Map keeps insertion order).
export const groupByFix = <Card extends GroupedCard>(cards: Card[]) => {
  const groups = new Map<string, Card[]>();
  for (const card of cards) {
    const key = groupKey(card);
    groups.set(key, [...(groups.get(key) ?? []), card]);
  }
  return [...groups.values()].map((members) => {
    const ranked = [...members].sort(byRisk);
    const [lead] = ranked as [Card, ...Card[]];
    const sameFix =
      ranked.length > 1
        ? ranked.map((member) => ({
            cveId: member.cveId,
            headline: member.headline,
            cvssScore: member.severity.cvssScore,
            isExploited: member.badges.isExploited,
            nvd: member.links.nvd,
          }))
        : [];
    return { ...lead, sameFix };
  });
};
