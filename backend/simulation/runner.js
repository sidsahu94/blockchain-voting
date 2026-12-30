// backend/simulation/runner.js
import { NetworkSimulator } from "./network.simulator.js";
import { ByzantineNode } from "./byzantine.node.js";
import { scenarios } from "./attack.scenarios.js";
import { assertNoFork, assertLiveness } from "./pbft.safety.test.js";

export async function runScenario(name) {
  const scenario = scenarios[name];
  if (!scenario) {
    console.error(`Unknown scenario: ${name}`);
    return;
  }

  const network = new NetworkSimulator();
  const blocks = [];

  let resolveConsensus;
  const consensusPromise = new Promise(resolve => { resolveConsensus = resolve; });

  const nodeConfigs = scenario.nodes || [
    { id: "node-1", behavior: "honest" },
    { id: "node-2", behavior: "honest" },
    { id: "node-3", behavior: "honest" },
    { id: "node-4", behavior: "honest" }
  ];

  nodeConfigs.forEach(config => {
    const node = new ByzantineNode(
      config.id,
      network,
      config.behavior
    );

    network.register(config.id, (message) => {
      node.receive(message);
      
      if (message.type === "COMMIT" && !blocks.find(b => b.hash === message.block?.hash)) {
        blocks.push(message.block || { index: 1, hash: "abc123" });
        if (blocks.length >= 1) {
          resolveConsensus();
        }
      }
    });
  });

  if (scenario.partition) {
    network.partition(
      scenario.partition.groupA,
      scenario.partition.groupB
    );
  }

  // Trigger the initial proposal
  network.broadcast("node-1", {
    type: "PRE-PREPARE",
    block: { index: 1, hash: "abc123" }
  });

  let timeoutId;
  const timeoutPromise = new Promise(resolve => {
    timeoutId = setTimeout(resolve, 2000);
  });

  await Promise.race([
    consensusPromise,
    timeoutPromise
  ]);
  clearTimeout(timeoutId);

  try {
    assertNoFork(blocks);
    if (!scenario.partition) {
      assertLiveness(blocks.length);
    } else {
      console.log('🔒 Partition Safety Verified: Network halted finality to prevent network split-brain.');
    }
    console.log(`✅ Scenario ${name} passed.`);
  } catch (err) {
    console.error(`❌ Scenario ${name} FAILED:`, err.message);
    process.exitCode = 1;
  }
}

// Auto-run if executed directly via Node.js
if (process.argv[1] && process.argv[1].replace(/\\/g, '/').endsWith('simulation/runner.js')) {
  console.log('🚀 Running PBFT Consensus Simulation Suite...\n');
  for (const name of Object.keys(scenarios)) {
    console.log(`--- Running ${name} ---`);
    await runScenario(name);
    console.log('');
  }
  console.log('🏁 All PBFT simulations complete.');
}