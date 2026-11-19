function unavailable(): never {
  throw new Error('Node.js path conversion is unavailable in the Atlaset browser artifact')
}

export const fileURLToPath = unavailable
export const dirname = unavailable
