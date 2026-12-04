/** Production, test, example or vendored, from the path alone. Browser-safe. */
import type { CodeScope } from '../core/model';

export function scopeOf(path: string): CodeScope {
  const p = `/${path.toLowerCase()}`;
  if (/\/(vendor|vendored|third_party|third-party|external)\//.test(p)) return 'vendored';
  if (/\/(test|tests|__tests__|spec|specs|testing|test-d|fixtures?|testdata|__mocks__|e2e|benchmarks?)\//.test(p) || /\.(test|spec|test-d|bench)\.[a-z]+$/.test(p) || /\/(test_[^/]+|[^/]+_test)\.py$/.test(p) || /_test\.go$/.test(p) || /(Tests?|IT)\.java$|\/Test[A-Z][^/]*\.java$/.test(`/${path}`) || p.endsWith('/conftest.py')) return 'test';
  if (/\/(examples?|samples?|demos?|docs?)\//.test(p)) return 'example';
  return 'production';
}
