// The accessibility scan every spec shares: one rule set and one form of report.

import AxeBuilder from '@axe-core/playwright'
import type { Page } from '@playwright/test'

// violations waits until the page stands still, scans it and returns one line for each broken rule.
export async function violations(page: Page): Promise<string[]> {
  // Contrast is judged on the settled screen: running fades and colour transitions would be measured half-way.
  // An animation that stays paused never finishes, so the wait ends after two seconds.
  await page.evaluate(() =>
    Promise.race([
      Promise.all(
        document
          .getAnimations()
          .filter((animation) => animation.effect?.getComputedTiming().endTime !== Infinity)
          .map((animation) => animation.finished.catch(() => undefined)),
      ),
      new Promise((resolve) => setTimeout(resolve, 2_000)),
    ]),
  )
  const report = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22a', 'wcag22aa']).analyze()
  return report.violations.map((rule) => `${rule.id}: ${rule.nodes.map((node) => node.target.join(' ')).join(', ')}`)
}
