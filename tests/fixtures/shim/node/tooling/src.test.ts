import { expect, test } from 'vitest';
import { sum } from './src';

test('adds two values', () => {
  expect(sum(2, 3)).toBe(5);
});
