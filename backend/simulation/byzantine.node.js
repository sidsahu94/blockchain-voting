// backend/simulation/byzantine.node.js
export class ByzantineNode {
  constructor(id, network, behavior) {
    this.id = id;
    this.network = network;
    this.behavior = behavior;
    this.seen = new Set();
    this.prepared = false;
    this.committed = false;
  }

  receive(message) {
    if (!message || this.behavior === "drop") return;

    const msgKey = `${message.type}-${message.block?.index || message.index}-${this.id}`;
    if (this.seen.has(msgKey)) return;
    this.seen.add(msgKey);

    if (this.behavior === "double-propose" && message.type === "PRE-PREPARE") {
      this.network.broadcast(this.id, {
        ...message,
        block: { ...message.block, index: message.block.index + 1000 }
      });
      return;
    }

    if (this.behavior === "delay") {
      setTimeout(() => {
        this.network.broadcast(this.id, message);
      }, 300);
      return;
    }

    // Honest PBFT state transition logic
    if (message.type === "PRE-PREPARE" && !this.prepared) {
      this.prepared = true;
      this.network.broadcast(this.id, {
        type: "PREPARE",
        index: message.block?.index,
        block: message.block
      });
    } else if (message.type === "PREPARE" && !this.committed) {
      this.committed = true;
      this.network.broadcast(this.id, {
        type: "COMMIT",
        index: message.index || message.block?.index,
        block: message.block
      });
    }
  }
}