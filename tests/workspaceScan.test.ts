import { afterEach, describe, expect, it } from 'vitest';
import { mkdtemp, mkdir, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { collectWorkspaceFiles } from '../server/app.ts';

const temporaryRoots: string[] = [];

afterEach(async () => {
  await Promise.all(temporaryRoots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

describe('workspace inventory scan completeness', () => {
  it('includes security-sensitive source directories and test files', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'quantumshield-scan-'));
    temporaryRoots.push(root);
    await mkdir(path.join(root, 'src', 'engine'), { recursive: true });
    await mkdir(path.join(root, 'tests'), { recursive: true });
    await writeFile(path.join(root, 'src', 'engine', 'pqc.ts'), 'export const pqc = true;');
    await writeFile(path.join(root, 'tests', 'security.test.ts'), 'it("security", () => {});');

    const files = await collectWorkspaceFiles(root, root);
    expect(files.map((file) => path.relative(root, file).replace(/\\\\/g, '/'))).toContain('src/engine/pqc.ts');
    expect(files.map((file) => path.relative(root, file).replace(/\\\\/g, '/'))).toContain('tests/security.test.ts');
  });

  it('does not follow symlinks outside the workspace root', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'quantumshield-scan-'));
    const outside = await mkdtemp(path.join(os.tmpdir(), 'quantumshield-outside-'));
    temporaryRoots.push(root, outside);
    await writeFile(path.join(outside, 'secret.ts'), 'export const secret = true;');
    await symlink(outside, path.join(root, 'external-link'), 'dir');

    const files = await collectWorkspaceFiles(root, root);
    expect(files.some((file) => file.includes('secret.ts'))).toBe(false);
  });

  it('fails closed when a requested scan directory cannot be read', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'quantumshield-scan-'));
    temporaryRoots.push(root);

    await expect(collectWorkspaceFiles(path.join(root, 'missing'), root)).rejects.toThrow(/Workspace scan incomplete/);
  });
});
