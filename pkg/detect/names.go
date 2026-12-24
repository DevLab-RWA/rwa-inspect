package detect

import (
	"slices"

	"github.com/devlab-rwa/rwa-inspect/pkg/collect"
	"github.com/devlab-rwa/rwa-inspect/pkg/report"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

func probeAddress(label string) common.Address {
	return common.BytesToAddress(crypto.Keccak256([]byte("rwa-inspect/" + label)))
}

// Addresses used in simulated calls; nobody has their keys
var (
	Stranger = probeAddress("stranger")
	account  = probeAddress("account")
	other    = probeAddress("other")
)

// Function is a known function that performs an action
type Function struct {
	Action    report.Action
	Signature string
	Args      []any
	// SelfArgs make a harmless call that succeeds for anyone when holders act on their own balance
	SelfArgs []any
}

func (f Function) Selector() collect.Selector { return collect.SelectorOf(f.Signature) }

func (f Function) Call() []byte { return collect.Pack(f.Signature, f.Args...) }

func fn(action report.Action, signature string, args ...any) Function {
	return Function{Action: action, Signature: signature, Args: args}
}

func self(f Function, args ...any) Function {
	f.SelfArgs = args
	return f
}

var (
	one      = uint64(1)
	zero     = uint64(0)
	empty    = []byte{}
	accounts = []common.Address{account}
	others   = []common.Address{other}
	ones     = []uint64{1}
	part     = crypto.Keccak256Hash([]byte("rwa-inspect/partition"))
	anyRole  = crypto.Keccak256Hash([]byte("rwa-inspect/role"))
)

// Functions known to perform an action. pause() and unpause() are chosen by the current state.
var Known = []Function{
	fn(report.Mint, "mint(address,uint256)", account, one),
	fn(report.Mint, "mint(uint256)", one),
	fn(report.Mint, "mintTo(address,uint256)", account, one),
	fn(report.Mint, "issue(uint256)", one),
	fn(report.Mint, "issue(address,uint256)", account, one),
	fn(report.Mint, "issue(address,uint256,bytes)", account, one, empty),
	fn(report.Mint, "issueByPartition(bytes32,address,uint256,bytes)", part, account, one, empty),
	fn(report.Mint, "issueTokens(address,uint256)", account, one),
	fn(report.Mint, "issueTokensCustom(address,uint256,uint256,uint256,string,uint64)", account, one, zero, zero, empty, zero),
	fn(report.Mint, "increaseSupply(uint256)", one),
	fn(report.Mint, "increaseSupplyToAddress(uint256,address)", one, account),
	fn(report.Mint, "controllerMint(address,uint256)", account, one),
	fn(report.Mint, "crosschainMint(address,uint256)", account, one),
	fn(report.Mint, "batchMint(address[],uint256[])", accounts, ones),
	fn(report.Mint, "bulkMint(address[],uint256[])", accounts, ones),

	self(fn(report.Burn, "burn(uint256)", one), zero),
	self(fn(report.Burn, "burnFrom(address,uint256)", account, one), account, zero),
	fn(report.Burn, "burn(address,uint256)", account, one),
	fn(report.Burn, "burn(address,uint256,string)", account, one, empty),
	fn(report.Burn, "omnibusBurn(address,address,uint256,string)", account, other, one, empty),
	self(fn(report.Burn, "redeem(uint256)", one), zero),
	fn(report.Burn, "decreaseSupply(uint256)", one),
	fn(report.Burn, "decreaseSupplyFromAddress(uint256,address)", one, account),
	fn(report.Burn, "controllerBurn(address,uint256)", account, one),
	fn(report.Burn, "controllerRedeem(address,uint256,bytes,bytes)", account, one, empty, empty),
	fn(report.Burn, "crosschainBurn(address,uint256)", account, one),
	fn(report.Burn, "destroyBlackFunds(address)", account),
	fn(report.Burn, "destroyBlockedFunds(address)", account),
	fn(report.Burn, "wipeFrozenAddress(address)", account),
	fn(report.Burn, "batchBurn(address[],uint256[])", accounts, ones),
	fn(report.Burn, "adminBurn(address,uint256)", account, one),

	fn(report.Freeze, "setFrozenTokens(address,uint256)", account, one),
	fn(report.Freeze, "setAddressFrozen(address,bool)", account, true),
	fn(report.Freeze, "freezePartialTokens(address,uint256)", account, one),
	fn(report.Freeze, "freeze(address)", account),
	fn(report.Freeze, "freezeAccount(address)", account),
	fn(report.Freeze, "freezeBatch(address[])", accounts),
	fn(report.Freeze, "batchSetAddressFrozen(address[],bool[])", accounts, ones),
	fn(report.Freeze, "batchFreezePartialTokens(address[],uint256[])", accounts, ones),

	fn(report.ForcedTransfer, "forcedTransfer(address,address,uint256)", account, other, one),
	fn(report.ForcedTransfer, "forceTransfer(address,address,uint256)", account, other, one),
	fn(report.ForcedTransfer, "batchForcedTransfer(address[],address[],uint256[])", accounts, others, ones),
	fn(report.ForcedTransfer, "controllerTransfer(address,address,uint256,bytes,bytes)", account, other, one, empty, empty),
	fn(report.ForcedTransfer, "recoveryAddress(address,address,address)", account, other, other),
	fn(report.ForcedTransfer, "seize(address,address,uint256)", account, other, one),
	fn(report.ForcedTransfer, "omnibusSeize(address,address,address,uint256,string)", account, other, other, one, empty),
	fn(report.ForcedTransfer, "seize(address,address,uint256,string)", account, other, one, empty),

	fn(report.Allowlist, "setStatus(address,uint8,uint64)", account, one, zero),
	fn(report.Allowlist, "addToAllowlist(address)", account),
	fn(report.Allowlist, "addToAllowlist(address[])", accounts),
	fn(report.Allowlist, "addToWhitelist(address)", account),
	fn(report.Allowlist, "registerIdentity(address,address,uint16)", account, other, one),
	fn(report.Allowlist, "setIdentityRegistry(address)", other),
	fn(report.Allowlist, "setCompliance(address)", other),
	fn(report.Allowlist, "setKYCRegistry(address)", other),
	fn(report.Allowlist, "setAllowlist(address)", other),
	fn(report.Allowlist, "setKYCRequirementGroup(uint256)", one),

	fn(report.Blocklist, "blacklist(address)", account),
	fn(report.Blocklist, "addBlackList(address)", account),
	fn(report.Blocklist, "addToBlacklist(address[])", accounts),
	fn(report.Blocklist, "addToBlocklist(address)", account),
	fn(report.Blocklist, "addToBlocklist(address[])", accounts),
	fn(report.Blocklist, "addToBlockedList(address)", account),
	fn(report.Blocklist, "addToDenylist(address[])", accounts),
	fn(report.Blocklist, "blockAccounts(address[])", accounts),
	fn(report.Blocklist, "setBlocklist(address)", other),
	fn(report.Blocklist, "setSanctionsList(address)", other),

	fn(report.RoleAdmin, "transferOwnership(address)", account),
	fn(report.RoleAdmin, "setOwner(address)", account),
	fn(report.RoleAdmin, "grantRole(bytes32,address)", anyRole, account),
	fn(report.RoleAdmin, "revokeRole(bytes32,address)", anyRole, account),
	fn(report.RoleAdmin, "beginDefaultAdminTransfer(address)", account),
	fn(report.RoleAdmin, "addAgent(address)", account),
	fn(report.RoleAdmin, "configureMinter(address,uint256)", account, one),
	fn(report.RoleAdmin, "updateMasterMinter(address)", account),
	fn(report.RoleAdmin, "updatePauser(address)", account),
	fn(report.RoleAdmin, "updateBlacklister(address)", account),
	fn(report.RoleAdmin, "setSupplyController(address)", account),
	fn(report.RoleAdmin, "setSupplyControl(address)", account),
	fn(report.RoleAdmin, "setAssetProtectionRole(address)", account),
	fn(report.RoleAdmin, "setAuthority(address)", account),

	// Old tokens forward every call to a new contract after this
	fn(report.Upgrade, "deprecate(address)", other),

	fn(report.AuditorChange, "scheduleAuditorChange(address)", account),
	fn(report.AuditorChange, "setAuditor(address)", account),
}

var (
	pauseCall   = fn(report.Pause, "pause()")
	unpauseCall = fn(report.Pause, "unpause()")
)

// PauseCall is the function that can work in the current state
func PauseCall(paused bool) Function {
	if paused {
		return unpauseCall
	}
	return pauseCall
}

// getter is a function that names one privileged address
type getter struct {
	signature string
	mechanism report.Mechanism
	actions   []report.Action
}

var getters = []getter{
	{"owner()", report.ByOwner, nil},
	{"getOwner()", report.ByOwner, nil},
	{"masterMinter()", report.ByAddress, []report.Action{report.RoleAdmin}},
	{"pauser()", report.ByAddress, []report.Action{report.Pause}},
	{"blacklister()", report.ByAddress, []report.Action{report.Blocklist}},
	{"rescuer()", report.ByAddress, nil},
	{"supplyController()", report.ByAddress, []report.Action{report.Mint, report.Burn}},
	{"supplyControl()", report.ByAddress, []report.Action{report.Mint, report.Burn}},
	{"assetProtectionRole()", report.ByAddress, []report.Action{report.Freeze, report.Burn}},
	{"minter()", report.ByAddress, []report.Action{report.Mint, report.Burn}},
	{"controller()", report.ByAddress, nil},
	{"admin()", report.ByAddress, nil},
	{"governance()", report.ByAddress, nil},
}

// roleNames are common AccessControl role constants
var roleNames = []string{
	"MINTER_ROLE", "BURNER_ROLE", "PAUSER_ROLE", "UNPAUSER_ROLE", "PAUSE_ROLE", "UNPAUSE_ROLE", "UPGRADER_ROLE", "UPGRADE_ROLE",
	"FREEZER_ROLE", "FREEZE_ROLE", "SEIZER_ROLE", "FORCED_TRANSFER_ROLE", "RECOVERY_ROLE", "WIPER_ROLE", "ISSUER_ROLE", "REDEEMER_ROLE",
	"BLACKLISTER_ROLE", "BLOCKLISTER_ROLE", "LIST_CONFIGURER_ROLE", "DENYLISTER_ROLE", "WHITELIST_ROLE", "WHITELISTER_ROLE", "ALLOWLIST_ROLE", "KYC_ROLE",
	"KYC_CONFIGURER_ROLE", "COMPLIANCE_ROLE", "CONTROLLER_ROLE", "MANAGER_ROLE", "MANAGER_ADMIN", "OPERATOR_ROLE", "ADMIN_ROLE",
	"GUARDIAN_ROLE", "ORACLE_ROLE", "ASSET_PROTECTION_ROLE", "SUPPLY_CONTROLLER_ROLE", "SUPPLY_CONTROLLER_MANAGER_ROLE",
	"AGENT_ROLE", "OWNER_ROLE", "TRANSFER_ROLE", "DEPOSITOR_ROLE", "CONFIGURER_ROLE", "TREASURER_ROLE", "PRICER_ROLE",
	"PROPOSER_ROLE", "EXECUTOR_ROLE", "CANCELLER_ROLE", "TIMELOCK_ADMIN_ROLE",
}

// harmless functions give no power over other holders; the name is not proof of behaviour
var harmless = []string{
	"name()", "symbol()", "decimals()", "totalSupply()", "balanceOf(address)", "allowance(address,address)",
	"transfer(address,uint256)", "transferFrom(address,address,uint256)", "approve(address,uint256)",
	"increaseAllowance(address,uint256)", "decreaseAllowance(address,uint256)", "increaseApproval(address,uint256)", "decreaseApproval(address,uint256)",
	"increment(address,uint256)", "decrement(address,uint256)", "transferFromWithBatch(address[],address[],uint256[])",
	"transferBatch(address[],uint256[])", "transferFromBatch(address[],address[],uint256[])", "batchTransfer(address[],uint256[])",
	"permit(address,address,uint256,uint256,uint8,bytes32,bytes32)", "permit(address,address,uint256,uint256,bytes)", "nonces(address)",
	"DOMAIN_SEPARATOR()", "eip712Domain()", "PERMIT_TYPEHASH()", "authorizationState(address,bytes32)",
	"transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)",
	"transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,bytes)",
	"receiveWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)",
	"receiveWithAuthorization(address,address,uint256,uint256,uint256,bytes32,bytes)",
	"cancelAuthorization(address,bytes32,uint8,bytes32,bytes32)", "cancelAuthorization(address,bytes32,bytes)",
	"TRANSFER_WITH_AUTHORIZATION_TYPEHASH()", "RECEIVE_WITH_AUTHORIZATION_TYPEHASH()", "CANCEL_AUTHORIZATION_TYPEHASH()",
	"supportsInterface(bytes4)", "version()", "currency()", "paused()", "owner()", "getOwner()", "pendingOwner()", "acceptOwnership()", "renounceOwnership()",
	"hasRole(bytes32,address)", "getRoleAdmin(bytes32)", "getRoleMember(bytes32,uint256)", "getRoleMemberCount(bytes32)", "getRoleMembers(bytes32)",
	"DEFAULT_ADMIN_ROLE()", "renounceRole(bytes32,address)",
	"defaultAdmin()", "defaultAdminDelay()", "defaultAdminDelayIncreaseWait()", "pendingDefaultAdmin()", "pendingDefaultAdminDelay()",
	"acceptDefaultAdminTransfer()", "cancelDefaultAdminTransfer()",
	"changeDefaultAdminDelay(uint48)", "rollbackDefaultAdminDelay()",
	"proxiableUUID()", "UPGRADE_INTERFACE_VERSION()", "implementation()", "admin()", "authority()",
	"changeAdmin(address)", "getImplementationAuthority()", "setImplementationAuthority(address)", // the admin of a proxy is reported separately
	"unfreeze(address)", "unblacklist(address)", "isBlacklisted(address)", "isFrozen(address)", "getBlackListStatus(address)", "isBlackListed(address)",
	"removeBlackList(address)", "removeFromBlockedList(address)", "isBlocked(address)", "minterAllowance(address)", "isMinter(address)", "removeMinter(address)",
	"canSend(address)", "canReceive(address)", "canTransfer(address,address,uint256)", "getFrozenTokens(address)",
	"identityRegistry()", "compliance()", "onchainID()", "isAgent(address)", "removeAgent(address)",
	"unfreezePartialTokens(address,uint256)", "batchUnfreezePartialTokens(address[],uint256[])",
	"setName(string)", "setSymbol(string)", "setOnchainID(address)",
	"isControllable()", "controllers()", "isIssuable()", "getDocument(bytes32)", "getAllDocuments()", "setDocument(bytes32,string,bytes32)", "removeDocument(bytes32)",
	"disclosureURI()", "setDisclosureURI(string)", "redemptionEscrow()", "returnEscrowedRWA(address,uint256)",
	"masterMinter()", "pauser()", "blacklister()", "rescuer()", "updateRescuer(address)", "rescueERC20(address,address,uint256)",
	"supplyController()", "supplyControl()", "assetProtectionRole()", "minter()", "controller()", "governance()",
	"unBlacklist(address)", "unfreezeBatch(address[])", "target()", "allowlist()", "blocklist()", "sanctionsList()", "kycRegistry()", "kycRequirementGroup()",
	"isAllowed(address)", "isTrusted(address)", "VERSION()", "multiTransfer(address[],uint256[])",
	"deprecated()", "upgradedAddress()", "balances(address)", "allowed(address,address)", "maximumFee()", "basisPointsRate()", "_totalSupply()", "MAX_UINT()",
	"EIP712_VERSION_PREFIX()", "EIP712_DOMAIN_HASH_DEPRECATED()", "assetProtectionRoleDeprecated()", "betaDelegateWhitelisterDeprecated()",
	"proposedOwnerDeprecated()", "ownerDeprecated()", "supplyControllerDeprecated()", "MAX_NONCE_INCREMENT()", "cancelPermits(uint256)", "reclaimToken()",
	"transferWithAuthorizationBatch(address[],address[],uint256[],uint256[],uint256[],bytes32[],bytes[])",
	"transferWithAuthorizationBatch(address[],address[],uint256[],uint256[],uint256[],bytes32[],uint8[],bytes32[],bytes32[])",
	// Setup functions, which upgradeable contracts let run once
	"initialize()", "initialize(string,string)", "initialize(string,string,uint8)", "initialize(string,string,address,uint256)", "initialize(string,string,address,address,address)",
	"initialize(string,string,string,uint8,address,address,address,address)", "initialize(uint48,address,address,address)",
	"initializeV2(string)", "initializeV2_1(address)", "initializeV2_2(address[],string)",
}

// setOnce functions of the DevLab platform work only until deployment ends
var setOnce = []string{"setSupplyController(address)", "setRedemptionEscrow(address)"}

// SetOnce tells whether a platform function works only until deployment ends
func SetOnce(signature string) bool { return slices.Contains(setOnce, signature) }

var (
	benign    = map[collect.Selector]bool{}
	roleByKey = map[common.Hash]string{{}: "DEFAULT_ADMIN_ROLE"}
)

func init() {
	for _, s := range harmless {
		benign[collect.SelectorOf(s)] = true
	}
	for _, f := range append(append([]Function{pauseCall, unpauseCall, fn(report.Upgrade, "setTarget(address)", other)}, Known...), upgradeCalls...) {
		benign[f.Selector()] = true
	}
	for _, name := range roleNames {
		roleByKey[crypto.Keccak256Hash([]byte(name))] = name
		benign[collect.SelectorOf(name+"()")] = true
	}
}
