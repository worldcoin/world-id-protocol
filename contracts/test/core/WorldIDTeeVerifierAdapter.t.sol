// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {Verifier} from "../../src/core/Verifier.sol";
import {WorldIDVerifier} from "../../src/core/WorldIDVerifier.sol";
import {WorldIDTeeVerifierAdapter} from "../../src/core/WorldIDTeeVerifierAdapter.sol";
import {IProveKitTeeVerifier} from "../../src/core/interfaces/IProveKitTeeVerifier.sol";
import {IWorldIDTeeVerifierAdapter, Mode} from "../../src/core/interfaces/IWorldIDTeeVerifierAdapter.sol";
import {StatementHash} from "../../src/core/libraries/StatementHash.sol";
import {
    OprfKeyRegistryMock,
    WorldIDRegistryMock,
    CredentialSchemaIssuerRegistryMock,
    credentialIssuerIdCorrect,
    rpIdCorrect,
    rootCorrect
} from "./WorldIDVerifierTest.t.sol";

/// @dev Test stand-in for the attestation verifier. It trusts one signer where the real contract asks a registry.
contract ProveKitTeeVerifierStandIn is IProveKitTeeVerifier {
    address public constant REGISTRY = address(0);
    address internal immutable SIGNER;

    constructor(address signer) {
        SIGNER = signer;
    }

    function attest(bytes calldata evidence) external returns (bool) {
        if (evidence.length != 129) return false;

        bytes32 statementHash = bytes32(evidence[0:32]);
        bytes32 proofHash = bytes32(evidence[32:64]);
        address signer = ecrecover(
            keccak256(abi.encode(statementHash, proofHash)),
            uint8(evidence[128]),
            bytes32(evidence[64:96]),
            bytes32(evidence[96:128])
        );
        if (signer != SIGNER) return false;

        assembly {
            tstore(statementHash, 1)
        }
        emit Attested(statementHash, proofHash, signer);
        return true;
    }

    function isAttested(bytes32 statementHash) external view returns (bool attested) {
        assembly {
            attested := tload(statementHash)
        }
    }
}

abstract contract AdapterFixture is Test {
    uint256 internal constant R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001;
    bytes32 internal constant VK_ID = 0x9f2c1d5e7a3b4c6d8e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f;
    bytes32 internal constant PROOF_HASH = 0x3a1f0e9d8c7b6a594837261504f3e2d1c0b9a8978685746352413f2e1d0c0b0a;

    uint256 internal constant ENCLAVE_KEY = 0xe1c1a7e;
    uint256 internal constant UNREGISTERED_KEY = 0xbadbad;

    address internal owner = makeAddr("owner");

    Verifier internal groth16Verifier;
    ProveKitTeeVerifierStandIn internal teeVerifier;
    WorldIDTeeVerifierAdapter internal adapter;

    function setUp() public virtual {
        groth16Verifier = new Verifier();
        teeVerifier = new ProveKitTeeVerifierStandIn(vm.addr(ENCLAVE_KEY));
        adapter = new WorldIDTeeVerifierAdapter(owner, address(groth16Verifier), address(teeVerifier), VK_ID);
    }

    function _setMode(Mode newMode) internal {
        vm.prank(owner);
        adapter.setMode(newMode);
    }

    function _attest(uint256 signerKey, bytes32 statementHash) internal returns (bool) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerKey, keccak256(abi.encode(statementHash, PROOF_HASH)));
        return teeVerifier.attest(abi.encodePacked(statementHash, PROOF_HASH, r, s, v));
    }
}

contract StatementHashTest is Test {
    function test_DomainTag() public pure {
        assertEq(StatementHash.DOMAIN_TAG, 0xf4700a6fcb41c380564afb3a4b69f984192ecaa66b86b70ed2e370391fd55534);
    }

    function test_MatchesKnownVector() public pure {
        uint256[] memory publicInputs = new uint256[](4);
        publicInputs[0] = 0x0af727d9412a9d5c73b685fd09dc39e727064e65b8269b233009edfc105f9853;
        publicInputs[1] = 0x1bae01b23e5f0ee96151331fffb0550351c52e5ee0ced452c762e120723ae702;
        publicInputs[2] = 0x001578ed0de47522ad0b38e87031739c6a65caecc39ce3410bf3799e756a220f;
        publicInputs[3] = 0x15d4b66e5417cb9875f6a2b5be9814dca80651d7c74b3b21685fdd494566e79f;

        assertEq(
            StatementHash.compute(0x9f2c1d5e7a3b4c6d8e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f, publicInputs),
            0xbba68d40eba437e3641f751e19c4153a884cba03c1480292700dd303e34c5df3
        );
    }

    function test_BindsCircuitInputCountAndOrder() public pure {
        uint256[] memory one = new uint256[](1);
        uint256[] memory oneAndZero = new uint256[](2);
        uint256[] memory zeroAndOne = new uint256[](2);
        one[0] = 1;
        oneAndZero[0] = 1;
        zeroAndOne[1] = 1;

        bytes32 hash = StatementHash.compute(bytes32(uint256(1)), oneAndZero);
        assertNotEq(hash, StatementHash.compute(bytes32(uint256(2)), oneAndZero));
        assertNotEq(hash, StatementHash.compute(bytes32(uint256(1)), one));
        assertNotEq(hash, StatementHash.compute(bytes32(uint256(1)), zeroAndOne));
    }
}

contract WorldIDTeeVerifierAdapterTest is AdapterFixture {
    bytes32 internal constant STATEMENT_HASH = 0x41f4c8924743cf442213dd97062dba1bf6102d51a19bffccf5734a99869b1f65;

    uint256[4] internal proof = [
        0x4906f4e17b969ef2cfc44bd96520f01a3f5c32972bca2e10b70e05e03e3d9f13,
        0x0d6d9a3456e9af7d8f6f78eb3380deb8c93505c062f62fa18b8ef8a2ccb55db8,
        0xa92a48edeb327b190048648788de9a8eff0abed5dc93bee8881387da40571278,
        0x38f52985c393efb732be8f54b5f00f7f25370ac5945de84e0d8d2f2d298866b8
    ];

    uint256[15] internal input = [
        0x1bae01b23e5f0ee96151331fffb0550351c52e5ee0ced452c762e120723ae702,
        0x1,
        0x252c8234509649bb469ecb7a7e758f306b41415f2d80d4d67967902d6f589a81,
        0x230e4f93a5f1187639314dd25e595db06dc18de219cfaeb8cfdf81d4afe910d5,
        0x699cfa47,
        0x0,
        0x0af727d9412a9d5c73b685fd09dc39e727064e65b8269b233009edfc105f9853,
        0x1e,
        0x1a6ccf8f70e5de68,
        0x15d4b66e5417cb9875f6a2b5be9814dca80651d7c74b3b21685fdd494566e79f,
        0x00ac79da013272129ddceae6d20c0f579abd04b0a00160ed2be2151bf4014e8d,
        0x187ce5ac507fe0760e95d1893cc6ebf3a115eb9adeaa355c14cc52722a2275be,
        0x001578ed0de47522ad0b38e87031739c6a65caecc39ce3410bf3799e756a220f,
        0x18e3ab3d5fedc6eaa5e0d06a3a6f3dd5e0bf2d17b18b797a1cc6ff4706169d1e,
        0x0
    ];

    /// @dev A proof of `input` with its first word changed, which the Groth16 verifier rejects.
    function _invalidProof() internal view returns (uint256[4] memory invalid) {
        invalid = proof;
        invalid[0] = 0x2a184f5930f2b6a0f367f649a80757e081b3fb28b76fffcfe325d82df87395b3;
    }

    /// @dev The statement hash of the ProveKit circuit's public inputs for the Groth16 inputs `publicInputs`.
    function _hashOf(bytes32 vkId, uint256[15] memory publicInputs) internal pure returns (bytes32) {
        uint256[] memory circuitInputs = new uint256[](14);
        circuitInputs[0] = publicInputs[1];
        circuitInputs[1] = publicInputs[2];
        circuitInputs[2] = publicInputs[3];
        circuitInputs[3] = publicInputs[4];
        circuitInputs[4] = publicInputs[5];
        circuitInputs[5] = publicInputs[6];
        circuitInputs[6] = publicInputs[8];
        circuitInputs[7] = publicInputs[9];
        circuitInputs[8] = publicInputs[10];
        circuitInputs[9] = publicInputs[11];
        circuitInputs[10] = publicInputs[12];
        circuitInputs[11] = publicInputs[13];
        circuitInputs[12] = publicInputs[14];
        circuitInputs[13] = publicInputs[0];
        return StatementHash.compute(vkId, circuitInputs);
    }

    function _expectTeeVerifierCalls(uint64 count) internal {
        vm.expectCall(address(teeVerifier), abi.encodeCall(IProveKitTeeVerifier.isAttested, (STATEMENT_HASH)), count);
    }

    function _expectGroth16VerifierCalls(uint64 count) internal {
        vm.expectCall(address(groth16Verifier), abi.encodeCall(Verifier.verifyCompressedProof, (proof, input)), count);
    }

    function test_StatementHashOfFixture() public view {
        assertEq(_hashOf(VK_ID, input), STATEMENT_HASH);
    }

    function test_AttestationOnly_AcceptsStatementOfNoirFixtureProof() public {
        bytes32 noirVkId = 0x9afa1eece9dae160219031e4ec24d7f056b085654ea43d7c9382ca1cf85bcd23;
        adapter = new WorldIDTeeVerifierAdapter(owner, address(groth16Verifier), address(teeVerifier), noirVkId);
        _setMode(Mode.AttestationOnly);
        // The public inputs of `crates/proof/noir/oprf-nullifier-proof/Prover.toml` and its nullifier, in the
        // Groth16 verifier's order.
        uint256[15] memory noirInput = [
            382023449302451689820058732184955704061094725219916843543873533324687804555,
            4242,
            19037598474602150174935475944965340829216795940473064039209388058233204431288,
            3549932221586364715003722955756497910920276078443163728621283280434115857197,
            1783446000,
            1500000000,
            14215929515479009984751917935014344082150835663566579083007945264825305524498,
            30,
            42,
            7,
            13110737332748686957213227532372331804841484462026817228789345888724719252100,
            11316413608138461200472475322997510655221648250692048780718147382621096522287,
            11259375,
            1234567890,
            6697484268586176009119486561889585674186999134622438745286630469585729473719
        ];
        assertTrue(_attest(ENCLAVE_KEY, 0xca6e0d93d844f1f922e5bc109a987afde361f689514d6c33bfdc323bc9ad5952));

        adapter.verifyCompressedProof(proof, noirInput);
    }

    function test_AttestationOnly_RejectsOtherTreeDepthEvenIfAttested() public {
        _setMode(Mode.AttestationOnly);
        uint256[15] memory otherDepthInput = input;
        otherDepthInput[7] = 29;
        assertEq(_hashOf(VK_ID, otherDepthInput), STATEMENT_HASH);
        assertTrue(_attest(ENCLAVE_KEY, STATEMENT_HASH));

        vm.expectRevert(IWorldIDTeeVerifierAdapter.AttestationMissing.selector);
        adapter.verifyCompressedProof(proof, otherDepthInput);
    }

    ////////////////////////////////////////////////////////////
    //                      Groth16Only                       //
    ////////////////////////////////////////////////////////////

    function test_StartsInGroth16Only() public view {
        assertEq(uint8(adapter.mode()), uint8(Mode.Groth16Only));
    }

    function test_Groth16Only_AcceptsValidProofWithoutCallingTeeVerifier() public {
        vm.expectCall(address(teeVerifier), "", 0);
        adapter.verifyCompressedProof(proof, input);
    }

    function test_Groth16Only_RejectsInvalidProofEvenIfAttested() public {
        assertTrue(_attest(ENCLAVE_KEY, STATEMENT_HASH));

        vm.expectRevert(Verifier.ProofInvalid.selector);
        adapter.verifyCompressedProof(_invalidProof(), input);
    }

    ////////////////////////////////////////////////////////////
    //                  AttestationOptional                   //
    ////////////////////////////////////////////////////////////

    function test_AttestationOptional_AcceptsValidProofUnattested() public {
        _setMode(Mode.AttestationOptional);

        _expectTeeVerifierCalls(1);
        adapter.verifyCompressedProof(proof, input);
    }

    function test_AttestationOptional_AcceptsValidProofAttested() public {
        _setMode(Mode.AttestationOptional);
        assertTrue(_attest(ENCLAVE_KEY, STATEMENT_HASH));

        adapter.verifyCompressedProof(proof, input);
    }

    function test_AttestationOptional_AcceptsValidProofWronglyAttested() public {
        _setMode(Mode.AttestationOptional);
        assertFalse(_attest(UNREGISTERED_KEY, STATEMENT_HASH));

        adapter.verifyCompressedProof(proof, input);
    }

    function test_AttestationOptional_RejectsInvalidProofEvenIfAttested() public {
        _setMode(Mode.AttestationOptional);
        assertTrue(_attest(ENCLAVE_KEY, STATEMENT_HASH));

        vm.expectRevert(Verifier.ProofInvalid.selector);
        adapter.verifyCompressedProof(_invalidProof(), input);
    }

    ////////////////////////////////////////////////////////////
    //                  AttestationRequired                   //
    ////////////////////////////////////////////////////////////

    function test_AttestationRequired_AcceptsValidProofAttested() public {
        _setMode(Mode.AttestationRequired);
        assertTrue(_attest(ENCLAVE_KEY, STATEMENT_HASH));

        _expectGroth16VerifierCalls(1);
        _expectTeeVerifierCalls(1);
        adapter.verifyCompressedProof(proof, input);
    }

    function test_AttestationRequired_RejectsValidProofUnattested() public {
        _setMode(Mode.AttestationRequired);

        vm.expectRevert(IWorldIDTeeVerifierAdapter.AttestationMissing.selector);
        adapter.verifyCompressedProof(proof, input);
    }

    function test_AttestationRequired_RejectsEvidenceFromUnregisteredSigner() public {
        _setMode(Mode.AttestationRequired);
        assertFalse(_attest(UNREGISTERED_KEY, STATEMENT_HASH));

        vm.expectRevert(IWorldIDTeeVerifierAdapter.AttestationMissing.selector);
        adapter.verifyCompressedProof(proof, input);
    }

    function test_AttestationRequired_RejectsAttestationOfOtherPublicInputs() public {
        _setMode(Mode.AttestationRequired);
        uint256[15] memory otherInput = input;
        otherInput[14] = 1;
        assertTrue(_attest(ENCLAVE_KEY, _hashOf(VK_ID, otherInput)));

        vm.expectRevert(IWorldIDTeeVerifierAdapter.AttestationMissing.selector);
        adapter.verifyCompressedProof(proof, input);
    }

    function test_AttestationRequired_RejectsAttestationOfOtherCircuit() public {
        _setMode(Mode.AttestationRequired);
        assertTrue(_attest(ENCLAVE_KEY, _hashOf(bytes32(uint256(VK_ID) + 1), input)));

        vm.expectRevert(IWorldIDTeeVerifierAdapter.AttestationMissing.selector);
        adapter.verifyCompressedProof(proof, input);
    }

    function test_AttestationRequired_RejectsInvalidProofEvenIfAttested() public {
        _setMode(Mode.AttestationRequired);
        assertTrue(_attest(ENCLAVE_KEY, STATEMENT_HASH));

        vm.expectRevert(Verifier.ProofInvalid.selector);
        adapter.verifyCompressedProof(_invalidProof(), input);
    }

    function test_AttestationRequired_RejectsPublicInputOutsideFieldEvenIfAttested() public {
        _setMode(Mode.AttestationRequired);
        uint256[15] memory unreducedInput = input;
        unreducedInput[0] += R;
        assertTrue(_attest(ENCLAVE_KEY, _hashOf(VK_ID, unreducedInput)));

        vm.expectRevert(Verifier.PublicInputNotInField.selector);
        adapter.verifyCompressedProof(proof, unreducedInput);
    }

    function test_AttestationRequired_ReadsAttestationInStaticCall() public {
        _setMode(Mode.AttestationRequired);
        assertTrue(_attest(ENCLAVE_KEY, STATEMENT_HASH));

        (bool success,) = address(adapter)
            .staticcall(abi.encodeCall(IWorldIDTeeVerifierAdapter.verifyCompressedProof, (proof, input)));
        assertTrue(success);
    }

    ////////////////////////////////////////////////////////////
    //                    AttestationOnly                     //
    ////////////////////////////////////////////////////////////

    function test_AttestationOnly_AcceptsAttestedWithoutCallingGroth16Verifier() public {
        _setMode(Mode.AttestationOnly);
        assertTrue(_attest(ENCLAVE_KEY, STATEMENT_HASH));

        vm.expectCall(address(groth16Verifier), "", 0);
        adapter.verifyCompressedProof(proof, input);
    }

    function test_AttestationOnly_AcceptsInvalidProofAttested() public {
        _setMode(Mode.AttestationOnly);
        assertTrue(_attest(ENCLAVE_KEY, STATEMENT_HASH));

        adapter.verifyCompressedProof(_invalidProof(), input);
    }

    function test_AttestationOnly_RejectsValidProofUnattested() public {
        _setMode(Mode.AttestationOnly);

        vm.expectRevert(IWorldIDTeeVerifierAdapter.AttestationMissing.selector);
        adapter.verifyCompressedProof(proof, input);
    }

    function test_AttestationOnly_RejectsEvidenceFromUnregisteredSigner() public {
        _setMode(Mode.AttestationOnly);
        assertFalse(_attest(UNREGISTERED_KEY, STATEMENT_HASH));

        vm.expectRevert(IWorldIDTeeVerifierAdapter.AttestationMissing.selector);
        adapter.verifyCompressedProof(proof, input);
    }

    function test_AttestationOnly_RejectsAttestationOfOtherPublicInputs() public {
        _setMode(Mode.AttestationOnly);
        uint256[15] memory otherInput = input;
        otherInput[0] += 1;
        assertTrue(_attest(ENCLAVE_KEY, _hashOf(VK_ID, otherInput)));

        vm.expectRevert(IWorldIDTeeVerifierAdapter.AttestationMissing.selector);
        adapter.verifyCompressedProof(proof, input);
    }

    function test_AttestationOnly_RejectsPublicInputOutsideFieldEvenIfAttested() public {
        _setMode(Mode.AttestationOnly);

        for (uint256 i = 0; i < 15; i++) {
            uint256[15] memory unreducedInput = input;
            unreducedInput[i] += R;
            assertTrue(_attest(ENCLAVE_KEY, _hashOf(VK_ID, unreducedInput)));

            vm.expectRevert(IWorldIDTeeVerifierAdapter.PublicInputNotInField.selector);
            adapter.verifyCompressedProof(proof, unreducedInput);
        }
    }

    function test_AttestationOnly_AcceptsLargestFieldElement() public {
        _setMode(Mode.AttestationOnly);
        uint256[15] memory largestInput = input;
        largestInput[0] = R - 1;
        assertTrue(_attest(ENCLAVE_KEY, _hashOf(VK_ID, largestInput)));

        adapter.verifyCompressedProof(proof, largestInput);
    }

    function test_FieldOrderMatchesGroth16Verifier() public {
        uint256[15] memory boundaryInput = input;

        boundaryInput[0] = R - 1;
        vm.expectRevert(Verifier.ProofInvalid.selector);
        adapter.verifyCompressedProof(proof, boundaryInput);

        boundaryInput[0] = R;
        vm.expectRevert(Verifier.PublicInputNotInField.selector);
        adapter.verifyCompressedProof(proof, boundaryInput);
    }

    function test_VerifyCompressedProofHasGroth16VerifierSelector() public pure {
        assertEq(IWorldIDTeeVerifierAdapter.verifyCompressedProof.selector, Verifier.verifyCompressedProof.selector);
    }

    function test_PublicInputNotInFieldMatchesGroth16VerifierError() public pure {
        assertEq(IWorldIDTeeVerifierAdapter.PublicInputNotInField.selector, Verifier.PublicInputNotInField.selector);
    }

    ////////////////////////////////////////////////////////////
    //              Failing attestation verifier              //
    ////////////////////////////////////////////////////////////

    function _breakTeeVerifier() internal {
        vm.mockCallRevert(address(teeVerifier), IProveKitTeeVerifier.isAttested.selector, "broken");
    }

    function test_FailingTeeVerifier_DoesNotAffectGroth16Only() public {
        _breakTeeVerifier();

        adapter.verifyCompressedProof(proof, input);
    }

    function test_FailingTeeVerifier_FailsAttestationOptional() public {
        _setMode(Mode.AttestationOptional);
        _breakTeeVerifier();

        vm.expectRevert("broken");
        adapter.verifyCompressedProof(proof, input);
    }

    function test_FailingTeeVerifier_InvalidProofStillRevertsWithGroth16Error() public {
        _setMode(Mode.AttestationRequired);
        _breakTeeVerifier();

        vm.expectRevert(Verifier.ProofInvalid.selector);
        adapter.verifyCompressedProof(_invalidProof(), input);
    }

    ////////////////////////////////////////////////////////////
    //                  Mode and ownership                    //
    ////////////////////////////////////////////////////////////

    function test_SetMode_TakesEffectOnNextCall() public {
        adapter.verifyCompressedProof(proof, input);

        vm.expectEmit(address(adapter));
        emit IWorldIDTeeVerifierAdapter.ModeUpdated(Mode.Groth16Only, Mode.AttestationRequired);
        _setMode(Mode.AttestationRequired);
        assertEq(uint8(adapter.mode()), uint8(Mode.AttestationRequired));
        vm.expectRevert(IWorldIDTeeVerifierAdapter.AttestationMissing.selector);
        adapter.verifyCompressedProof(proof, input);

        _setMode(Mode.AttestationOnly);
        vm.expectRevert(IWorldIDTeeVerifierAdapter.AttestationMissing.selector);
        adapter.verifyCompressedProof(proof, input);

        _setMode(Mode.AttestationOptional);
        adapter.verifyCompressedProof(proof, input);

        vm.expectEmit(address(adapter));
        emit IWorldIDTeeVerifierAdapter.ModeUpdated(Mode.AttestationOptional, Mode.Groth16Only);
        _setMode(Mode.Groth16Only);
        adapter.verifyCompressedProof(proof, input);
    }

    function test_SetMode_RevertsForNonOwner() public {
        address stranger = makeAddr("stranger");

        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, stranger));
        adapter.setMode(Mode.AttestationOnly);

        assertEq(uint8(adapter.mode()), uint8(Mode.Groth16Only));
    }

    function test_SetMode_RevertsForValueOutsideEnum() public {
        vm.prank(owner);
        (bool success,) = address(adapter).call(abi.encodeWithSelector(IWorldIDTeeVerifierAdapter.setMode.selector, 4));
        assertFalse(success);
    }

    function test_OwnershipTransferIsTwoStep() public {
        address newOwner = makeAddr("newOwner");

        vm.prank(owner);
        adapter.transferOwnership(newOwner);
        assertEq(adapter.owner(), owner);

        vm.prank(newOwner);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, newOwner));
        adapter.setMode(Mode.AttestationRequired);

        vm.prank(newOwner);
        adapter.acceptOwnership();
        assertEq(adapter.owner(), newOwner);

        vm.prank(newOwner);
        adapter.setMode(Mode.AttestationRequired);
        vm.prank(owner);
        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableUnauthorizedAccount.selector, owner));
        adapter.setMode(Mode.Groth16Only);
    }

    function test_Constructor_SetsImmutables() public view {
        assertEq(adapter.owner(), owner);
        assertEq(address(adapter.GROTH16_VERIFIER()), address(groth16Verifier));
        assertEq(address(adapter.TEE_VERIFIER()), address(teeVerifier));
        assertEq(adapter.VK_ID(), VK_ID);
    }

    function test_Constructor_RevertsOnZeroAddress() public {
        vm.expectRevert(IWorldIDTeeVerifierAdapter.ZeroAddress.selector);
        new WorldIDTeeVerifierAdapter(owner, address(0), address(teeVerifier), VK_ID);

        vm.expectRevert(IWorldIDTeeVerifierAdapter.ZeroAddress.selector);
        new WorldIDTeeVerifierAdapter(owner, address(groth16Verifier), address(0), VK_ID);

        vm.expectRevert(abi.encodeWithSelector(Ownable.OwnableInvalidOwner.selector, address(0)));
        new WorldIDTeeVerifierAdapter(address(0), address(groth16Verifier), address(teeVerifier), VK_ID);
    }
}

/// @dev The adapter swapped into `WorldIDVerifier` in place of its Groth16 verifier.
contract WorldIDVerifierWithTeeAdapterTest is AdapterFixture {
    bytes32 internal constant STATEMENT_HASH = 0xbed44fd579a22280f80beb688e85c0a81822f8a2aede0e9d9c5c9a6c9af2b58c;
    bytes32 internal constant SESSION_STATEMENT_HASH =
        0x0190a89f21de945c731258abdada68cefc63539669dad5f124157529a4400ddc;

    WorldIDVerifier internal worldIDVerifier;

    uint256 internal nullifier = 0x5968cd4d3c50bfd2305671d1092bee10ccb679b93db3ca779b6477e4885e476;
    uint64 internal expiresAtMin = 0x6a54cd68;
    uint256 internal action = 0x978cc65f06353d8543971b65da8751833ff1253a192f58bed14f2739c0a345;
    uint256 internal signalHash = 0x1578ed0de47522ad0b38e87031739c6a65caecc39ce3410bf3799e756a220f;
    uint256 internal nonce = 0x38ed3d4d95deac6e369dde48890d5b14b49a2d26a0b2e8854d429ff7c52cf99;

    uint256[5] internal proof = [
        0x2a184f5930f2b6a0f367f649a80757e081b3fb28b76fffcfe325d82df87395b3,
        0xf6849ab589365a7537beeb70014958ae261fe2dd7fdbf5c4823c6b527aefa34,
        0xac5ee090f2ee180619c5c9825f22cee8873fc0d4764b7b0c5ffd7802d8f2e0f9,
        0x4a221ef1d3b5522ac95f38db43afda6863d34836f7a8cff0b50aa9c8ca52e727,
        rootCorrect
    ];

    uint256 internal sessionId = 0x2018a266d26fbc1cd41743cc3126321302b8f0af39c367fe5718eeafb341d494;
    uint256 internal sessionNonce = 0xa138dc568a2548155f3991625ddec3b466d2a49b19d6ff26a94ba0310cdf5ba;
    uint256[2] internal sessionNullifier = [
        0x8ce710377b04b2605fd6c5545f15f638527bd0315f223b8c2c070a4ac0a62d0,
        0x2b6b35cb561c84d7a137fbc715c9df67152fa28c1b81042a4c0e80d1ba01b00
    ];
    uint256[5] internal sessionProof = [
        0x4930872a26a12446d943042e1958e65d4b3eecca9bf2b80c6bdba2dd24f37467,
        0x15bba2773377d7ef96c76ede7d8d12bc5725441961de9f1b330484e1f24a19a8,
        0x86dc81c5fccb1de6766036f308db3b6e1e6eb0fa7d780096d701cc97fb4a20f1,
        0x3d4279efe1806d0c7747915b9852ade3738e8ffd87604e01034ca78e8cb81c54,
        rootCorrect
    ];

    function setUp() public override {
        super.setUp();

        bytes memory initData = abi.encodeCall(
            WorldIDVerifier.initialize,
            (
                address(new CredentialSchemaIssuerRegistryMock()),
                address(new WorldIDRegistryMock()),
                address(new OprfKeyRegistryMock()),
                address(groth16Verifier),
                5 hours
            )
        );
        worldIDVerifier = WorldIDVerifier(address(new ERC1967Proxy(address(new WorldIDVerifier()), initData)));
        worldIDVerifier.updateVerifier(address(adapter));

        vm.warp(expiresAtMin + 1 hours);
    }

    function _verify() internal view {
        worldIDVerifier.verify(
            nullifier, action, rpIdCorrect, nonce, signalHash, expiresAtMin, credentialIssuerIdCorrect, 0, proof
        );
    }

    function _verifySession() internal view {
        worldIDVerifier.verifySession(
            rpIdCorrect,
            sessionNonce,
            signalHash,
            expiresAtMin,
            credentialIssuerIdCorrect,
            0,
            sessionId,
            sessionNullifier,
            sessionProof
        );
    }

    function test_Groth16Only_VerifiesAsBefore() public view {
        _verify();
        _verifySession();
    }

    function test_AttestationOptional_VerifiesWithoutAttestation() public {
        _setMode(Mode.AttestationOptional);

        _verify();
    }

    function test_AttestationRequired_VerifiesAfterAttestInSameTransaction() public {
        _setMode(Mode.AttestationRequired);

        vm.expectEmit(address(teeVerifier));
        emit IProveKitTeeVerifier.Attested(STATEMENT_HASH, PROOF_HASH, vm.addr(ENCLAVE_KEY));
        assertTrue(_attest(ENCLAVE_KEY, STATEMENT_HASH));

        _verify();
    }

    function test_AttestationRequired_VerifiesSessionProofOnlyWithItsOwnAttestation() public {
        _setMode(Mode.AttestationRequired);
        assertTrue(_attest(ENCLAVE_KEY, STATEMENT_HASH));

        vm.expectRevert(IWorldIDTeeVerifierAdapter.AttestationMissing.selector);
        _verifySession();

        assertTrue(_attest(ENCLAVE_KEY, SESSION_STATEMENT_HASH));
        _verifySession();
    }

    function test_AttestationRequired_RevertsWithoutAttestation() public {
        _setMode(Mode.AttestationRequired);

        vm.expectRevert(IWorldIDTeeVerifierAdapter.AttestationMissing.selector);
        _verify();
    }

    function test_AttestationRequired_RejectsNullifierOtherThanProven() public {
        _setMode(Mode.AttestationRequired);
        assertTrue(_attest(ENCLAVE_KEY, STATEMENT_HASH));

        vm.expectRevert(Verifier.ProofInvalid.selector);
        worldIDVerifier.verify(
            nullifier + 1, action, rpIdCorrect, nonce, signalHash, expiresAtMin, credentialIssuerIdCorrect, 0, proof
        );
    }

    function test_AttestationOnly_BindsAttestationToNullifier() public {
        _setMode(Mode.AttestationOnly);
        assertTrue(_attest(ENCLAVE_KEY, STATEMENT_HASH));

        _verify();

        vm.expectRevert(IWorldIDTeeVerifierAdapter.AttestationMissing.selector);
        worldIDVerifier.verify(
            nullifier + 1, action, rpIdCorrect, nonce, signalHash, expiresAtMin, credentialIssuerIdCorrect, 0, proof
        );
    }
}
