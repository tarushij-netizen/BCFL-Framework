// SPDX-License-Identifier: GPL-3.0
/*
    Copyright 2021 0KIMS association.

    This file is generated with [snarkJS](https://github.com/iden3/snarkjs).

    snarkJS is a free software: you can redistribute it and/or modify it
    under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    snarkJS is distributed in the hope that it will be useful, but WITHOUT
    ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
    or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public
    License for more details.

    You should have received a copy of the GNU General Public License
    along with snarkJS. If not, see <https://www.gnu.org/licenses/>.
*/

pragma solidity >=0.7.0 <0.9.0;

contract UploadVerifier {
    // Scalar field size
    uint256 constant r    = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    // Base field size
    uint256 constant q   = 21888242871839275222246405745257275088696311157297823662689037894645226208583;

    // Verification Key data
    uint256 constant alphax  = 14665284572966626671647441635458751322551367086574719635452626545788826432240;
    uint256 constant alphay  = 2240006994513999607127660060312145162064223152579789596600268507786155135965;
    uint256 constant betax1  = 2381996235410155785968605140071280507243983068642599634320091453356466161560;
    uint256 constant betax2  = 2613556922241212424630146824759171883512169404967371373645832735170568121366;
    uint256 constant betay1  = 18982026999083898271665022805738687523464339708850737132549589305624769460588;
    uint256 constant betay2  = 6621993417553949877645637412390379004673875986883371397832848966763625260337;
    uint256 constant gammax1 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 constant gammax2 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 constant gammay1 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 constant gammay2 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;
    uint256 constant deltax1 = 11433849434471482399835707949376218077800820192780698116591367792571853502092;
    uint256 constant deltax2 = 5401562953778358406202099838209415419984598652811120320971933149756185010951;
    uint256 constant deltay1 = 8777855656292062515799361180310884484392899478814982836240955494238781691696;
    uint256 constant deltay2 = 13483304498816288820535238387432725525747690455012658314617989035991017476354;

    
    uint256 constant IC0x = 19884557676012255773127091702708973989979568931266193211993218803930337615581;
    uint256 constant IC0y = 3258187196979414017114330290465175881157241720035958366957264793348104882658;
    
    uint256 constant IC1x = 3060031305859544920807252080030675162516474512566828692528714194081272932292;
    uint256 constant IC1y = 9871837935991574265717513975242458287166709029155222982290972334722664907711;
    
    uint256 constant IC2x = 19125676902326111226040547086258741925370601343265161152600579185679562663547;
    uint256 constant IC2y = 15610227120448966888461596479071437484615977762312512363598976841558250163138;
    
    uint256 constant IC3x = 5695112254818456187431275526060663157072915676938674186730428737471398128992;
    uint256 constant IC3y = 476523048116180472574952644216404671371429304773849304777089392453870796792;
    
    uint256 constant IC4x = 16234851953900477422342346349436994521639877308588253188836247920799972404426;
    uint256 constant IC4y = 20661079422291025318959507973967699589202706291655868675819441576760689307443;
    
    uint256 constant IC5x = 6948073396667297593792369547196220872097184157802090951838416904844285594242;
    uint256 constant IC5y = 16584629970359893412121507854122923151630050973149892421031036293811518609339;
    
    uint256 constant IC6x = 6758625104730385271507712391181617784723782493839268521615737361717074767122;
    uint256 constant IC6y = 1722665411130623540638498197705308861400849084785639096995439845522707475682;
    
    uint256 constant IC7x = 3624768830719316311945086056962900799555860553489779617052847989896604505050;
    uint256 constant IC7y = 11070483585381576326071657537783495155913789923888282989444759857421301822764;
    
    uint256 constant IC8x = 10299141076616797056885295136249624830917191607048916832756414894214606624499;
    uint256 constant IC8y = 5899094768463425012736041450036497337922523684350864231691653884127833594884;
    
    uint256 constant IC9x = 12023281292250261234315806084053476251990838775682242485565483776736104370590;
    uint256 constant IC9y = 5795491739512611519457894263150565856807528326988862347106199525520703034373;
    
    uint256 constant IC10x = 21091050863667633180156287734490024393132163632035598609367028045962833918283;
    uint256 constant IC10y = 7266963362247693175344132979500197353555608363415403666682842915391723484705;
    
    uint256 constant IC11x = 12290964014127820911050897432364876813739916435450209530408966164348641281420;
    uint256 constant IC11y = 3270555368801006889866039545967009401633011999093374082250671877977458553936;
    
 
    // Memory data
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;

    uint16 constant pLastMem = 896;

    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, uint[2] calldata _pC, uint[11] calldata _pubSignals) public view returns (bool) {
        assembly {
            function checkField(v) {
                if iszero(lt(v, r)) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }
            
            // G1 function to multiply a G1 value(x,y) to value in an address
            function g1_mulAccC(pR, x, y, s) {
                let success
                let mIn := mload(0x40)
                mstore(mIn, x)
                mstore(add(mIn, 32), y)
                mstore(add(mIn, 64), s)

                success := staticcall(sub(gas(), 2000), 7, mIn, 96, mIn, 64)

                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }

                mstore(add(mIn, 64), mload(pR))
                mstore(add(mIn, 96), mload(add(pR, 32)))

                success := staticcall(sub(gas(), 2000), 6, mIn, 128, pR, 64)

                if iszero(success) {
                    mstore(0, 0)
                    return(0, 0x20)
                }
            }

            function checkPairing(pA, pB, pC, pubSignals, pMem) -> isOk {
                let _pPairing := add(pMem, pPairing)
                let _pVk := add(pMem, pVk)

                mstore(_pVk, IC0x)
                mstore(add(_pVk, 32), IC0y)

                // Compute the linear combination vk_x
                
                g1_mulAccC(_pVk, IC1x, IC1y, calldataload(add(pubSignals, 0)))
                
                g1_mulAccC(_pVk, IC2x, IC2y, calldataload(add(pubSignals, 32)))
                
                g1_mulAccC(_pVk, IC3x, IC3y, calldataload(add(pubSignals, 64)))
                
                g1_mulAccC(_pVk, IC4x, IC4y, calldataload(add(pubSignals, 96)))
                
                g1_mulAccC(_pVk, IC5x, IC5y, calldataload(add(pubSignals, 128)))
                
                g1_mulAccC(_pVk, IC6x, IC6y, calldataload(add(pubSignals, 160)))
                
                g1_mulAccC(_pVk, IC7x, IC7y, calldataload(add(pubSignals, 192)))
                
                g1_mulAccC(_pVk, IC8x, IC8y, calldataload(add(pubSignals, 224)))
                
                g1_mulAccC(_pVk, IC9x, IC9y, calldataload(add(pubSignals, 256)))
                
                g1_mulAccC(_pVk, IC10x, IC10y, calldataload(add(pubSignals, 288)))
                
                g1_mulAccC(_pVk, IC11x, IC11y, calldataload(add(pubSignals, 320)))
                

                // -A
                mstore(_pPairing, calldataload(pA))
                mstore(add(_pPairing, 32), mod(sub(q, calldataload(add(pA, 32))), q))

                // B
                mstore(add(_pPairing, 64), calldataload(pB))
                mstore(add(_pPairing, 96), calldataload(add(pB, 32)))
                mstore(add(_pPairing, 128), calldataload(add(pB, 64)))
                mstore(add(_pPairing, 160), calldataload(add(pB, 96)))

                // alpha1
                mstore(add(_pPairing, 192), alphax)
                mstore(add(_pPairing, 224), alphay)

                // beta2
                mstore(add(_pPairing, 256), betax1)
                mstore(add(_pPairing, 288), betax2)
                mstore(add(_pPairing, 320), betay1)
                mstore(add(_pPairing, 352), betay2)

                // vk_x
                mstore(add(_pPairing, 384), mload(add(pMem, pVk)))
                mstore(add(_pPairing, 416), mload(add(pMem, add(pVk, 32))))


                // gamma2
                mstore(add(_pPairing, 448), gammax1)
                mstore(add(_pPairing, 480), gammax2)
                mstore(add(_pPairing, 512), gammay1)
                mstore(add(_pPairing, 544), gammay2)

                // C
                mstore(add(_pPairing, 576), calldataload(pC))
                mstore(add(_pPairing, 608), calldataload(add(pC, 32)))

                // delta2
                mstore(add(_pPairing, 640), deltax1)
                mstore(add(_pPairing, 672), deltax2)
                mstore(add(_pPairing, 704), deltay1)
                mstore(add(_pPairing, 736), deltay2)


                let success := staticcall(sub(gas(), 2000), 8, _pPairing, 768, _pPairing, 0x20)

                isOk := and(success, mload(_pPairing))
            }

            let pMem := mload(0x40)
            mstore(0x40, add(pMem, pLastMem))

            // Validate that all evaluations ∈ F
            
            checkField(calldataload(add(_pubSignals, 0)))
            
            checkField(calldataload(add(_pubSignals, 32)))
            
            checkField(calldataload(add(_pubSignals, 64)))
            
            checkField(calldataload(add(_pubSignals, 96)))
            
            checkField(calldataload(add(_pubSignals, 128)))
            
            checkField(calldataload(add(_pubSignals, 160)))
            
            checkField(calldataload(add(_pubSignals, 192)))
            
            checkField(calldataload(add(_pubSignals, 224)))
            
            checkField(calldataload(add(_pubSignals, 256)))
            
            checkField(calldataload(add(_pubSignals, 288)))
            
            checkField(calldataload(add(_pubSignals, 320)))
            

            // Validate all evaluations
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
             return(0, 0x20)
         }
     }
 }
