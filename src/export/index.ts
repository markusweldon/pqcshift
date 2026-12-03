import type { ScanResult } from '../core/model';
import { toCbom } from './cbom';
import { toMarkdown } from './markdown';
import { toSarif } from './sarif';

export const FORMATS = ['json', 'cbom', 'sarif', 'markdown'] as const;
export type Format = (typeof FORMATS)[number];

export function render(r: ScanResult, format: Format): string {
  switch (format) {
    case 'json':
      return JSON.stringify(r, null, 2) + '\n';
    case 'cbom':
      return JSON.stringify(toCbom(r), null, 2) + '\n';
    case 'sarif':
      return JSON.stringify(toSarif(r), null, 2) + '\n';
    case 'markdown':
      return toMarkdown(r);
  }
}

export { toCbom, toMarkdown, toSarif };
