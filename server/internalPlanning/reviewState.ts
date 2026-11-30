import {exact,choice,integer} from './validation';
export const GY_ACTIONS=['REQUEST_REVIEW','REQUEST_CHANGES','WITHDRAW'] as const;
export type ReviewAction=typeof GY_ACTIONS[number];
export type ReviewState='DRAFT'|'REVIEW_REQUESTED'|'CHANGES_REQUESTED'|'WITHDRAWN';
export function gyReviewInput(value:unknown){
 const v=exact(value,['action','expectedVersion']);
 return {action:choice(v.action,GY_ACTIONS),expectedVersion:integer(v.expectedVersion,0,20)};
}
export function gyNextReview(state:ReviewState,action:ReviewAction):ReviewState|null{
 if(state==='WITHDRAWN')return null;
 if(action==='WITHDRAW')return 'WITHDRAWN';
 if(action==='REQUEST_REVIEW'&&(state==='DRAFT'||state==='CHANGES_REQUESTED'))return 'REVIEW_REQUESTED';
 if(action==='REQUEST_CHANGES'&&state==='REVIEW_REQUESTED')return 'CHANGES_REQUESTED';
 return null;
}
export function gyReplayHistory(actions:readonly ReviewAction[]){
 if(actions.length>20)throw Error('REVIEW_HISTORY_HOLD');
 let state:ReviewState='DRAFT';
 for(const action of actions){const next=gyNextReview(state,action);if(!next)throw Error('REVIEW_HISTORY_HOLD');state=next;}
 return {state,version:actions.length,releaseDecision:'HOLD' as const,productionReleaseAuthorized:false as const,externalExecutionEnabled:false as const,independentReviewVerified:false as const};
}
