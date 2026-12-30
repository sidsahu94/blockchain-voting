// backend/simulation/attack.scenarios.js
export const scenarios = {

  honestCluster: {
    nodes: [
      { id: "node-1", behavior: "honest" },
      { id: "node-2", behavior: "honest" },
      { id: "node-3", behavior: "honest" },
      { id: "node-4", behavior: "honest" }
    ]
  },

  oneByzantine: {
    nodes: [
      { id: "node-1", behavior: "honest" },
      { id: "node-2", behavior: "honest" },
      { id: "node-3", behavior: "honest" },
      { id: "node-4", behavior: "double-propose" }
    ]
  },

  networkPartition: {
    partition: {
      groupA: ["node-1", "node-2"],
      groupB: ["node-3", "node-4"]
    }
  }

};