// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract UAVRegistry {
    address public admin;

    mapping(string => address) public droneAddr;
    mapping(string => bool) public active;

    event DroneRegistered(string droneId, address addr);
    event DroneRevoked(string droneId);
    event CommandLogged(string droneId, bytes32 cmdHash, uint256 time);
    event TelemetryLogged(string droneId, bytes32 dataHash, uint256 time);

    constructor() {
        admin = msg.sender;
    }

    modifier onlyAdmin() {
        require(msg.sender == admin, "Not admin");
        _;
    }

    function registerDrone(string calldata id, address addr) external onlyAdmin {
        droneAddr[id] = addr;
        active[id] = true;
        emit DroneRegistered(id, addr);
    }

    function revokeDrone(string calldata id) external onlyAdmin {
        active[id] = false;
        emit DroneRevoked(id);
    }

    function isAuthorized(string calldata id) external view returns (bool) {
        return active[id];
    }

    function logCommand(string calldata id, bytes32 h) external onlyAdmin {
        emit CommandLogged(id, h, block.timestamp);
    }

    function logTelemetry(string calldata id, bytes32 h) external onlyAdmin {
        emit TelemetryLogged(id, h, block.timestamp);
    }
}