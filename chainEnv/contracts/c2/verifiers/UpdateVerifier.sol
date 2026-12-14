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

contract UpdateVerifier {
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
    uint256 constant deltax1 = 4552025988266317621871547645607861784951146718517755504711890729539724112802;
    uint256 constant deltax2 = 8458311507819130724757984720806801437897103160152159210971319185729880124497;
    uint256 constant deltay1 = 5248208809269252259012907940029186845886147886170882601917565847553426637790;
    uint256 constant deltay2 = 19483530814082074869919181160496029033407485757204376184675318881482459741359;

    
    uint256 constant IC0x = 72048538586965682361871012535013010345153375164436575376064836445157962382;
    uint256 constant IC0y = 13322101087152371247066648280872793010460194479359746492220582974501001123520;
    
    uint256 constant IC1x = 4299167474966045417850503301813216110997728101278175198197744356076597061833;
    uint256 constant IC1y = 15092586673632058728796939411886392609875689052432063864965456089007131207329;
    
    uint256 constant IC2x = 7104058251864352355761856202510215600595386910361383316115200459261715803586;
    uint256 constant IC2y = 21786555379066567305622493142608419621408894765201008277117687571485109487307;
    
    uint256 constant IC3x = 18354719146068621959093012767592335609938223440136109177193646564987945091750;
    uint256 constant IC3y = 11189165688754898099330782185578626979012747937970279447951232817732531744812;
    
    uint256 constant IC4x = 5938828357337295166540764453603406494205823137075713502410288968910173595872;
    uint256 constant IC4y = 15280972826705066419341142731987959365431935175723564878889751897245482494244;
    
    uint256 constant IC5x = 11319526009876782769021004805965711116863853907784671313295098271489149674658;
    uint256 constant IC5y = 6139231164013663101329207864716299007015319764406925182887815697911368560946;
    
    uint256 constant IC6x = 1362311599352479017679849074816986568697933820901646661603872279070759082032;
    uint256 constant IC6y = 21522701766177982449104762550217449986726218771317229521984382070448707336842;
    
    uint256 constant IC7x = 3941318339002220393802606441968157930126507678036930171274512986602311011115;
    uint256 constant IC7y = 4211808393290988691261419546924030550334565610369547630604776674149162826851;
    
    uint256 constant IC8x = 10342248650950083187686014547659503235845034536310032091141447451721396413869;
    uint256 constant IC8y = 2281955527564922420822089897906969892444299652628051054134352239543363098710;
    
    uint256 constant IC9x = 2673883858289752824521411584181545524131962039966390337055477695337207988950;
    uint256 constant IC9y = 1560235895228520296134369187892743570839071624916407048382144467629579418590;
    
    uint256 constant IC10x = 14030834380662304108215757228217492354976730363974523830071170734043880724123;
    uint256 constant IC10y = 11655471569605461958129529650127605876645238278823579751675442064064732868184;
    
    uint256 constant IC11x = 5975600249729418287445307807262257533281838084954900757807459246097377063039;
    uint256 constant IC11y = 13853453216920377404987917913596519523280964938023373836289435921826028310220;
    
    uint256 constant IC12x = 9775594546154410789735715528318082268903881862055385669220109045399117778527;
    uint256 constant IC12y = 11242519503433965906172898145957080941190749566761561483944735219760203749459;
    
    uint256 constant IC13x = 12356257132771835705323616258327220082237262312723639937016917418931586460732;
    uint256 constant IC13y = 13651421023613114263433426192270067228170913211816295879800634098917059430641;
    
 
    // Memory data
    uint16 constant pVk = 0;
    uint16 constant pPairing = 128;

    uint16 constant pLastMem = 896;

    function verifyProof(uint[2] calldata _pA, uint[2][2] calldata _pB, uint[2] calldata _pC, uint[13] calldata _pubSignals) public view returns (bool) {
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
                
                g1_mulAccC(_pVk, IC12x, IC12y, calldataload(add(pubSignals, 352)))
                
                g1_mulAccC(_pVk, IC13x, IC13y, calldataload(add(pubSignals, 384)))
                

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
            
            checkField(calldataload(add(_pubSignals, 352)))
            
            checkField(calldataload(add(_pubSignals, 384)))
            

            // Validate all evaluations
            let isValid := checkPairing(_pA, _pB, _pC, _pubSignals, pMem)

            mstore(0, isValid)
             return(0, 0x20)
         }
     }
 }
