/** What both data sources offer. The same SQL runs on either. */
export interface Db {
  query<Row>(sql: string, params?: unknown[]): Promise<Row[]>;
  /** Several statements without parameters (schema files). */
  exec(sql: string): Promise<void>;
  close(): Promise<void>;
}
