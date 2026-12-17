const hre = require("hardhat");
const fs = require("fs");

async function main() {
  const Factory = await hre.ethers.getContractFactory("UAVRegistry");
  const contract = await Factory.deploy();
  await contract.waitForDeployment();
  const address = await contract.getAddress();

  const artifact = await hre.artifacts.readArtifact("UAVRegistry");
  fs.writeFileSync(
    "deployment.json",
    JSON.stringify({ address, abi: artifact.abi }, null, 2)
  );
  console.log("Deployed to:", address);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});