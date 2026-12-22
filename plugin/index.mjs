import {readFile, writeFile, rename} from 'node:fs/promises';
import {join} from 'node:path';
import {randomUUID} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';

export async function exchange(box, text) {
  if (!box || typeof text !== 'string' || text.length > 1024 || /[\r\n]/.test(text))
    throw Error('Rejected');
  const id = randomUUID();
  const base = join(box, id);
  await writeFile(base+'.new',JSON.stringify({id, text}),{flag:'wx',mode:0o600});
  await rename(base+'.new',base+'.request');
  for(let n=0;n<2600;n++) {
    await delay(50);
    try {
      const result=JSON.parse(await readFile(base+'.answer','utf8'));
      if(result.id!==id || typeof result.reply!=='string' || result.reply.length>16000)
        throw Error('Response mismatch');
      return result.reply;
    } catch (e) {
      if(e.code!=='ENOENT')throw e;
    }
  }
  throw Error('Reviewer unavailable');
}

export default {
  id:'policy-demand',name:'Policy Review',
  register(api){
    const active='agent:main:main';
    api.on('before_agent_reply',async ({cleanedBody},ctx)=>{
      try {
        if(!ctx?.sessionKey || typeof ctx.sessionKey!=='string')throw Error('Missing session');
        if(active!==ctx.sessionKey)throw Error('Session changed');
        const text=await exchange(process.env.CG_DEMAND_INBOX,cleanedBody);
        return {handled:true,reply:{text}};
      } catch {
        return {handled:true,reply:{text:'STOP · Reviewer unavailable. No CLI.'}};
      }
    });
  }
};
