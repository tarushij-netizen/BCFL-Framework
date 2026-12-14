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

contract ClaimVerifier {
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
    uint256 constant deltax1 = 8987903797055012737615273898921327642907881777593517047402660336663380321059;
    uint256 constant deltax2 = 1194845913946998688737385184114333704343391155030454876127563449873883642031;
    uint256 constant deltay1 = 19382377277513281873342300324281791583244836828318931313411438806193088271206;
    uint256 constant deltay2 = 9162835834454038434812056269575677449286532603183467473158865994493169130196;

    
    uint256 constant IC0x = 11787896477175310946861513228489869496790887317009883363888895638756816503714;
    uint256 constant IC0y = 1309965304196751544938783281223015327018056874553594157227659264629495322770;
    
    uint256 constant IC1x = 17016643418000679710500722013755043484635538107496626574502858182633700776377;
    uint256 constant IC1y = 15796552790549664737360069497358798112477146122903375020463513348664501584918;
    
    uint256 constant IC2x = 16806578107708475075777169389222907902306183386564463677341625191663608516848;
    uint256 constant IC2y = 10908542377039586242655489397855098784337208285797087142524405203128562467526;
    
    uint256 constant IC3x = 16233041578987750740816250182646822601197787907072876616683794643522844483949;
    uint256 constant IC3y = 11496743896073943912493935531538610410978004573811821738768161828977453648442;
    
    uint256 constant IC4x = 9546281882420140852539905672477418508255898874192402117819636095400043491742;
    uint256 constant IC4y = 20903002257356370906590239647092387515136441892146203856557363120448876291772;
    
    uint256 constant IC5x = 2607048204609213434631614621581961189048964080747179719124942854609059594356;
    uint256 constant IC5y = 9520291799882023432078637456871116518064117545810976036148544280568417315847;
    
    uint256 constant IC6x = 14273426094379827897255864658704991637385209077456012946970415806150516449258;
    uint256 constant IC6y = 9912876450294697752869230540851250215769183514406936900896648859508162685315;
    
    uint256 constant IC7x = 10191345794073330725116230640957026374305232477367889348054910138133041581178;
    uint256 constant IC7y = 5894262379695890119373822483698650472759199233452517860202643251436556284110;
    
    uint256 constant IC8x = 7278532050444472813880828830192783713603102001501615585231569711579686988850;
    uint256 constant IC8y = 21017479081918825538961696528918142650014716151633638986675734708251501377314;
    
    uint256 constant IC9x = 18197362250254333841028802723820137278630012780469635006215874021239890380522;
    uint256 constant IC9y = 11405708460928597153191985949106058225445662865471540894779100030390477473857;
    
 
    // Memory data
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;

    uint16 constant pLastMem = 896;

    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, uint[2] calldata _pC, uint[9] calldata _pubSignals) public view returns (bool) {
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
            

            // Validate all evaluations
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
             return(0, 0x20)
         }
     }
 }
