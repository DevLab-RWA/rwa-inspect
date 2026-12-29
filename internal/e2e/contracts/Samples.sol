// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Burnable} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Burnable.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {TimelockController} from "@openzeppelin/contracts/governance/TimelockController.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {TransparentUpgradeableProxy} from "@openzeppelin/contracts/proxy/transparent/TransparentUpgradeableProxy.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import {BeaconProxy} from "@openzeppelin/contracts/proxy/beacon/BeaconProxy.sol";
import {UpgradeableBeacon} from "@openzeppelin/contracts/proxy/beacon/UpgradeableBeacon.sol";
import {Clones} from "@openzeppelin/contracts/proxy/Clones.sol";

contract OwnableToken is ERC20Burnable, Ownable2Step {
    constructor(address owner_) ERC20("Owned", "OWN") Ownable(owner_) {}

    function mint(address to, uint256 amount) external onlyOwner {
        _mint(to, amount);
    }
}

contract RenouncedToken is ERC20, Ownable {
    constructor() ERC20("Renounced", "REN") Ownable(msg.sender) {
        renounceOwnership();
    }

    function mint(address to, uint256 amount) external onlyOwner {
        _mint(to, amount);
    }
}

contract RoleToken is ERC20, AccessControl, Pausable {
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    bytes32 private constant HIDDEN = keccak256("a role without a known name");

    constructor(address admin, address minter) ERC20("Roles", "ROL") {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(MINTER_ROLE, minter);
        _grantRole(MINTER_ROLE, admin);
        _revokeRole(MINTER_ROLE, admin);
        _grantRole(HIDDEN, admin);
        _pause();
    }

    function mint(address to, uint256 amount) external onlyRole(MINTER_ROLE) whenNotPaused {
        _mint(to, amount);
    }

    function pause() external onlyRole(HIDDEN) {
        _pause();
    }

    function unpause() external onlyRole(HIDDEN) {
        _unpause();
    }

    function burn(address from, uint256 amount) external onlyRole(keccak256("BURNER_ROLE")) {
        _burn(from, amount);
    }
}

contract OpenToken is ERC20 {
    // Terminal colours, markup and a right-to-left mark
    constructor() ERC20("Open \x1b[31m<b>red\xe2\x80\xae", "OPN") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

// Keeps rights where the tool cannot see them
contract HiddenRightsToken is ERC20 {
    address private immutable _boss;
    address public immutable feed;

    constructor(address boss, address feed_) ERC20("Hidden", "HID") {
        _boss = boss;
        feed = feed_;
    }

    function mint(address to, uint256 amount) external {
        require(msg.sender == _boss);
        _mint(to, amount);
    }

    function secretPower() external {}
}

contract UUPSToken is ERC20, Ownable, UUPSUpgradeable {
    constructor(address owner_) ERC20("", "") Ownable(owner_) {}

    function setUp(address owner_) external {
        require(owner() == address(0));
        _transferOwnership(owner_);
    }

    function name() public pure override returns (string memory) {
        return "Upgradeable";
    }

    function symbol() public pure override returns (string memory) {
        return "UPG";
    }

    function _authorizeUpgrade(address) internal override onlyOwner {}
}

contract UnknownProxy {
    address private _code;

    constructor(address code_) {
        _code = code_;
    }

    fallback() external payable {
        address target = _code;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), target, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}

contract SampleSafe {
    uint256 public getThreshold;
    address[] private _owners;
    address private immutable _module;

    constructor(address[] memory owners, uint256 threshold, address module) {
        (_owners, getThreshold, _module) = (owners, threshold, module);
    }

    function getOwners() external view returns (address[] memory) {
        return _owners;
    }

    function getModulesPaginated(address, uint256) external view returns (address[] memory list, address next) {
        next = address(1);
        if (_module != address(0)) {
            list = new address[](1);
            list[0] = _module;
        }
    }
}

contract Feed {
    uint256 private immutable _at = block.timestamp;

    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80) {
        return (1, 1e8, _at, _at, 1);
    }
}

abstract contract Agents is Ownable {
    mapping(address => bool) public isAgent;

    event AgentAdded(address indexed agent);
    event AgentRemoved(address indexed agent);

    modifier onlyAgent() {
        require(isAgent[msg.sender], "AgentRole: caller does not have the Agent role");
        _;
    }

    function addAgent(address agent) public onlyOwner {
        isAgent[agent] = true;
        emit AgentAdded(agent);
    }

    function removeAgent(address agent) public onlyOwner {
        isAgent[agent] = false;
        emit AgentRemoved(agent);
    }
}

contract IdentityRegistry is Agents {
    mapping(address => bool) public isVerified;

    constructor(address owner_, address agent) Ownable(msg.sender) {
        addAgent(agent);
        _transferOwnership(owner_);
    }

    function registerIdentity(address account, address, uint16) external onlyAgent {
        isVerified[account] = true;
    }
}

// The rights of ERC-3643 without its transfer rules
contract PermissionedToken is ERC20, Agents {
    address public identityRegistry;
    address public compliance = address(0xC0);
    address public onchainID;
    mapping(address => bool) public isFrozen;

    constructor(address owner_, address agent, address formerAgent, address registry)
        ERC20("Permissioned", "PRM")
        Ownable(msg.sender)
    {
        identityRegistry = registry;
        addAgent(agent);
        addAgent(formerAgent);
        removeAgent(formerAgent);
        _transferOwnership(owner_);
    }

    function mint(address to, uint256 amount) external onlyAgent {
        require(IdentityRegistry(identityRegistry).isVerified(to), "Identity is not verified.");
        _mint(to, amount);
    }

    function burn(address from, uint256 amount) external onlyAgent {
        _burn(from, amount);
    }

    function forcedTransfer(address from, address to, uint256 amount) external onlyAgent returns (bool) {
        _transfer(from, to, amount);
        return true;
    }

    function setAddressFrozen(address account, bool frozen) external onlyAgent {
        isFrozen[account] = frozen;
    }

    function setIdentityRegistry(address registry) external onlyOwner {
        identityRegistry = registry;
    }
}

contract Samples {
    address public immutable safe;
    address public immutable timelock;
    address public immutable feed = address(new Feed());
    address public immutable ownable;
    address public immutable renounced = address(new RenouncedToken());
    address public immutable roles;
    address public immutable open = address(new OpenToken());
    address public immutable hidden;
    address public immutable transparent;
    address public immutable uups;
    address public immutable twoWays;
    address public immutable beacon;
    address public immutable clone;
    address public immutable unknown;
    address public immutable registry;
    address public immutable permissioned;

    constructor(address key) {
        address[] memory owners = new address[](5);
        for (uint160 i; i < 5; ++i) {
            owners[i] = address(0xA0 + i);
        }
        safe = address(new SampleSafe(owners, 3, address(0xBEEF)));
        address[] memory proposers = new address[](1);
        proposers[0] = safe;
        timelock = address(new TimelockController(2 days, proposers, proposers, address(0)));

        ownable = address(new OwnableToken(key));
        roles = address(new RoleToken(key, safe));
        hidden = address(new HiddenRightsToken(address(this), feed));
        transparent = address(new TransparentUpgradeableProxy(ownable, timelock, abi.encodeCall(ERC20.name, ())));
        UUPSToken implementation = new UUPSToken(key);
        uups = address(new ERC1967Proxy(address(implementation), abi.encodeCall(UUPSToken.setUp, (key))));
        twoWays = address(
            new TransparentUpgradeableProxy(address(implementation), timelock, abi.encodeCall(UUPSToken.setUp, (key)))
        );
        beacon = address(new BeaconProxy(address(new UpgradeableBeacon(ownable, safe)), ""));
        clone = Clones.clone(ownable);
        unknown = address(new UnknownProxy(ownable));
        registry = address(new IdentityRegistry(safe, key));
        permissioned = address(new PermissionedToken(safe, key, address(0xBAD), registry));
    }
}
