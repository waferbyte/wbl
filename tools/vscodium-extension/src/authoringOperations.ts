// This window's cooperating source writers share a lease. It is not a lock on
// other editors/processes: disk transactions and revision checks remain required.
let owner: string | undefined;
export function authoringOwner(): string | undefined { return owner; }
export async function withAuthoringWrite<T>(name: string, run: () => Promise<T>): Promise<T> {
  if (owner) throw new Error(`Source update is busy (${owner}); retry after it finishes.`);
  owner = name;
  try { return await run(); } finally { owner = undefined; }
}
