// backend/simulation/network.simulator.js
export class NetworkSimulator {
  constructor() {
    this.nodes = {};
  }

  register(nodeId, handler) {
    this.nodes[nodeId] = handler;
  }

  broadcast(from, message) {
    Object.entries(this.nodes).forEach(([nodeId, handler]) => {
      if (nodeId !== from) {
        // Asynchronous network jitter
        setTimeout(() => {
          handler(message);
        }, Math.random() * 100);
      }
    });
  }

  dropMessage(targetNode) {
    delete this.nodes[targetNode];
  }

  partition(nodeGroupA, nodeGroupB) {
    this.broadcast = (from, message) => {
      const inGroupA = nodeGroupA.includes(from);

      Object.entries(this.nodes).forEach(([nodeId, handler]) => {
        if (nodeId !== from) {
          const inTargetA = nodeGroupA.includes(nodeId);

          // Only broadcast if they are in the same partition
          if (inGroupA === inTargetA) {
            // 🛠️ FIX: Re-introduced network latency to prevent synchronous execution bugs
            setTimeout(() => {
              handler(message);
            }, Math.random() * 100);
          }
        }
      });
    };
  }
}