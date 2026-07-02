declare module 'esquery' {
  export function query(node: any, selector: string): any;
  export function matches(node: any, selector: string, variableMap?: Record<string, any>): boolean;
}
