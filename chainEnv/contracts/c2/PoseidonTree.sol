// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./PoseidonT3.sol";

/*
 * Append-only binary Merkle tree with Poseidon(2) nodes and empty leaf 0 -- the same tree as
 * chainfl/zkstate.MerkleTree and MerkleRoot in zk/circuits/lib.circom.
 *
 * Every root the tree ever had stays valid (isRoot). That is safe here: leaves are never removed,
 * so an old root only proves that a leaf existed, and every use of a leaf is guarded by a
 * nullifier, not by the root being recent. It also means a proof built against the root of a
 * moment ago is not invalidated by someone else's insert in between.
 */
library PoseidonTree {
    uint256 internal constant MAX_DEPTH = 32;

    struct Tree {
        uint256 depth;
        uint256 nextIndex;
        uint256 root;
        uint256[MAX_DEPTH] zeros;      // zeros[i]: root of an empty subtree of height i
        uint256[MAX_DEPTH] filled;     // filled[i]: last left node seen at level i
        mapping(uint256 => bool) isRoot;
    }

    function init(Tree storage t, uint256 depth) internal {
        require(depth > 0 && depth < MAX_DEPTH, "bad depth");
        require(t.depth == 0, "already initialised");
        t.depth = depth;
        uint256 z = 0;
        for (uint256 i = 0; i < depth; i++) {
            t.zeros[i] = z;
            t.filled[i] = z;
            z = PoseidonT3.hash([z, z]);
        }
        t.root = z;
        t.isRoot[z] = true;
    }

    function insert(Tree storage t, uint256 leaf) internal returns (uint256 index) {
        index = t.nextIndex;
        require(index < (uint256(1) << t.depth), "tree full");
        uint256 cur = leaf;
        uint256 idx = index;
        for (uint256 i = 0; i < t.depth; i++) {
            if (idx & 1 == 0) {
                t.filled[i] = cur;
                cur = PoseidonT3.hash([cur, t.zeros[i]]);
            } else {
                cur = PoseidonT3.hash([t.filled[i], cur]);
            }
            idx >>= 1;
        }
        t.nextIndex = index + 1;
        t.root = cur;
        t.isRoot[cur] = true;
    }
}
