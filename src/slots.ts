/** Concurrency slots shared by tasks and session turns: one global limit plus one per account. */
export class Slots {
  private total = 0;
  private readonly per = new Map<string, number>();
  private readonly listeners: (() => void)[] = [];
  private next = 0;

  constructor(
    readonly max: number,
    readonly maxPerAccount: number,
  ) {}

  get running(): number {
    return this.total;
  }

  runningOn(account: string): number {
    return this.per.get(account) ?? 0;
  }

  free(account: string): boolean {
    return this.total < this.max && this.runningOn(account) < this.maxPerAccount;
  }

  tryAcquire(account: string): boolean {
    if (!this.free(account)) return false;
    this.total++;
    this.per.set(account, this.runningOn(account) + 1);
    return true;
  }

  release(account: string): void {
    this.total--;
    this.per.set(account, this.runningOn(account) - 1);
    // Rotate who is asked first, so neither tasks nor sessions can starve the other.
    const n = this.listeners.length;
    const start = this.next++;
    for (let k = 0; k < n; k++) this.listeners[(start + k) % n]!();
  }

  onFree(fn: () => void): void {
    this.listeners.push(fn);
  }
}
