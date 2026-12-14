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
    uint256 constant deltax1 = 7339133300414402876371418614871156292372269962132439775209550823517899136403;
    uint256 constant deltax2 = 17121973088592891388774887523989103522304692594806394643710361353147282091792;
    uint256 constant deltay1 = 2858041287549188203116221466268159659244790101102742971692869263392339153485;
    uint256 constant deltay2 = 16658064523231449118912274180127963364965012698135314372929472439118995714669;

    
    uint256 constant IC0x = 5957526003193250604653635664676182944664930034200872416632612842393192930470;
    uint256 constant IC0y = 4120951145234284726782987852350096676913323650919049317700302479366382769521;
    
    uint256 constant IC1x = 14981046070959683202466256375512739446068928332141789675372051966136927579662;
    uint256 constant IC1y = 5121117848500870003213654490955303807420718690979205676313575960797696410681;
    
    uint256 constant IC2x = 3553236212682913171288844568541868018102557348633545756178541058899431295259;
    uint256 constant IC2y = 1919316820252364181836484748804602865632929281735694229926648147408388226063;
    
    uint256 constant IC3x = 434646646123531988730176663190152484162748005477040398598217306545491083439;
    uint256 constant IC3y = 11012397499339628831099926643734822627996979297205180606960661301571530537568;
    
    uint256 constant IC4x = 16097923741093655323469947033784623050957945817558401429719163490722939015155;
    uint256 constant IC4y = 21104408468242059497524339250477936946449952094801148797502529620701181581015;
    
    uint256 constant IC5x = 7731696345241713076873603475104598872839384970932588577420326645226588709747;
    uint256 constant IC5y = 14317885329455250644554653852178902663502770118634092790573581229177668233774;
    
    uint256 constant IC6x = 20021544916964156236774091175037760935300525586822636808198328562746658702538;
    uint256 constant IC6y = 14239499405888939292221764107299519842077901079057150267199031496541318663037;
    
    uint256 constant IC7x = 17372930107257737231632936292407998453803432975667665162359978300205123148226;
    uint256 constant IC7y = 1501480192933652088216147959568874191184012230590556209329748964359499905464;
    
    uint256 constant IC8x = 71774469022633351754390647372514108413448804957045987308794675039754390862;
    uint256 constant IC8y = 11958301334426276574269552523747266587315797977563076719255772627196015634106;
    
    uint256 constant IC9x = 10943404996680696432143782598841551321645454313859808836354089485948752768843;
    uint256 constant IC9y = 8572366982649349323611093577877569660418840922404885461034260629331159741212;
    
    uint256 constant IC10x = 3566009632295149319815278857414511480521378705598352053291428425716952318300;
    uint256 constant IC10y = 1102301147510775086584019923573833541233619589147145180495088232334122969207;
    
    uint256 constant IC11x = 1218884990734835517491097153249163231110794557371180691953034214066109730243;
    uint256 constant IC11y = 6988589270039429065718285806496921626864160564889014347763848629784740583192;
    
 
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
