import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {gyReviewInput,gyReplayHistory,gyNextReview} from '../server/internalPlanning/reviewState';
import {gvPrepare,gyVerifyCompleteRecord,gvCanonical} from '../server/internalPlanning/records';
import {planningCatalog} from '../src/services/internalPlanningCatalog';
test('1GY review transition policy never authorizes production',()=>{
 const history=gyReplayHistory(['REQUEST_REVIEW','REQUEST_CHANGES','REQUEST_REVIEW','WITHDRAW']);
 assert.equal(history.state,'WITHDRAWN');assert.equal(history.version,4);assert.equal(history.productionReleaseAuthorized,false);assert.equal(history.independentReviewVerified,false);
 assert.equal(gyNextReview('WITHDRAWN','REQUEST_REVIEW'),null);assert.throws(()=>gyReplayHistory(['REQUEST_CHANGES']));
});
test('1GY strict transition inputs and bounded history',()=>{
 assert.deepEqual(gyReviewInput({action:'REQUEST_REVIEW',expectedVersion:0}),{action:'REQUEST_REVIEW',expectedVersion:0});
 for(const value of [{action:'APPROVE',expectedVersion:0},{action:'REQUEST_REVIEW',expectedVersion:21},{action:'REQUEST_REVIEW',expectedVersion:0,approved:true}])assert.throws(()=>gyReviewInput(value));
 assert.throws(()=>gyReplayHistory(Array.from({length:21},(_,i)=>i%2?'REQUEST_CHANGES':'REQUEST_REVIEW')));
});
test('1GY recomputation rejects forged result even with matching digest',()=>{
 for(const item of planningCatalog){
  const p=gvPrepare(item.id,item.example),row={module:p.module,request_json:p.requestJson,request_sha256:p.requestSha256,planner_version:p.plannerVersion,result_json:p.resultJson,result_sha256:p.resultSha256};
  assert.equal(gyVerifyCompleteRecord(row).releaseDecision,'HOLD');
  const result=gvCanonical({...JSON.parse(p.resultJson),inconsistent:true}),hash=createHash('sha256').update('AADITECH-GV-RESULT-V1\n'+result).digest('hex');
  assert.throws(()=>gyVerifyCompleteRecord({...row,result_json:result,result_sha256:hash}),/RECORD_INTEGRITY_HOLD/);
  assert.throws(()=>gyVerifyCompleteRecord({...row,request_json:p.requestJson+' '}),/RECORD_INTEGRITY_HOLD/);
  assert.throws(()=>gyVerifyCompleteRecord({...row,planner_version:'UNKNOWN'}),/RECORD_INTEGRITY_HOLD/);
 }
});
