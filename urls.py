import os
import json,base64,re,io,wave
from django.contrib import admin
from django.contrib.auth import authenticate
from django.contrib.auth.models import User
from django.core import signing
from django.core.cache import cache
from django.db import IntegrityError
from django.http import JsonResponse
from django.urls import path
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from PIL import Image
from catalog.models import Clip,Review

def error(msg,status=400):return JsonResponse({'error':msg},status=status)
def limit(req,scope,count):
    key=scope+':'+req.META.get('REMOTE_ADDR','unknown')
    cache.add(key,0,60)
    return cache.incr(key)>count

# Desktop sessions use the existing Django session table with a separate
# namespace and no browser/admin login fields.
import secrets,hashlib
from datetime import timedelta
from django.contrib.sessions.models import Session
from django.contrib.sessions.backends.db import SessionStore
from django.utils.crypto import constant_time_compare
from django.utils.timezone import now

LIFETIME=timedelta(days=30)

def desktop_key(token):
    if not re.fullmatch(r'cc1_[a-zA-Z0-9_-]{43}',token):raise signing.BadSignature()
    return 'cc1_'+hashlib.sha256(token.encode()).hexdigest()[:36]

def session_user(token,renew=False):
    if not token.startswith('cc1_'):
        if renew:raise signing.BadSignature()
        return signing.loads(token,salt='cast-session',max_age=86400)
    key=desktop_key(token)
    entry=Session.objects.filter(pk=key,expire_date__gt=now()).first()
    if not entry:raise signing.BadSignature()
    state=entry.get_decoded()
    user=User.objects.filter(pk=state.get('cast_uid'),is_active=True,is_staff=False,is_superuser=False).first()
    if not user or not constant_time_compare(state.get('cast_hash',''),user.get_session_auth_hash()):
        Session.objects.filter(pk=key).delete()
        raise signing.BadSignature()
    if renew and not Session.objects.filter(pk=key,expire_date__gt=now()).update(expire_date=now()+LIFETIME):
        raise signing.BadSignature()
    return user.pk

def account_data(user,token):
    response=JsonResponse(dict(id=user.pk,name=user.username,avatar=face(user,True),token=token,**creator_details(user,True)))
    response['Cache-Control']='no-store'
    return response

@csrf_exempt
@require_POST
def resume(req):
    try:
        auth=req.headers.get('Authorization','')
        if not auth.startswith('Bearer cc1_'):raise signing.BadSignature()
        token=auth[7:]
        user=User.objects.get(pk=session_user(token,True),is_active=True,is_staff=False,is_superuser=False)
        return account_data(user,token)
    except (signing.BadSignature,User.DoesNotExist):return error('Session expired. Please sign in again.',403)

@csrf_exempt
@require_POST
def forget(req):
    auth=req.headers.get('Authorization','')
    if auth.startswith('Bearer cc1_'):
        try:Session.objects.filter(pk=desktop_key(auth[7:])).delete()
        except signing.BadSignature:pass
    return JsonResponse({'ok':True})

@csrf_exempt
@require_POST
def account(req):
    if limit(req,'account',15):return error('Try again in a minute.',429)
    try:
        data=json.loads(req.body)
        name=data['name'].strip().lower()
        password=data['password']
        if not re.fullmatch('[a-z0-9_]{3,24}',name) or not isinstance(password,str) or not 10<=len(password)<=256:return error('Invalid name or password length.')
        if data['create'] is True:
            if os.environ.get("COZYCAST_CLOSED","1" if os.environ.get("RENDER") else "0")=="1":return error("Registration closed. Ask the owner for a test account.",403)
            if User.objects.filter(username__iexact=name).exists():return error('Username already taken.')
            with transaction.atomic():
                user=User.objects.create_user(username=name,password=password)
        else:
            stored=User.objects.filter(username__iexact=name).values_list('username',flat=True).first()
            user=authenticate(username=stored or name,password=password)
        if not user or user.is_staff or user.is_superuser or not user.is_active:return error('Check your account details.',403)
        if data.get('remember') is True:
            token='cc1_'+secrets.token_urlsafe(32)
            state={'cast_uid':user.pk,'cast_hash':user.get_session_auth_hash()}
            Session.objects.filter(pk__startswith='cc1_',expire_date__lte=now()).delete()
            Session.objects.create(session_key=desktop_key(token),session_data=SessionStore().encode(state),expire_date=now()+LIFETIME)
        else:token=signing.dumps(user.pk,salt='cast-session')
        return account_data(user,token)
    except IntegrityError:return error('Username already taken.')
    except (KeyError,TypeError,ValueError,AttributeError):return error('Invalid account request.')

@csrf_exempt
@require_POST
def submit(req):
    if limit(req,'post',6):return error('Try again in a minute.',429)
    try:
        auth=req.headers.get('Authorization','')
        if not auth.startswith('Bearer '):return error('Sign in first.',403)
        user=User.objects.get(pk=session_user(auth[7:]),is_active=True)
    except (signing.BadSignature,User.DoesNotExist):return error('Please sign in again.',403)
    try:
        data=json.loads(req.body)
        title=data['title'].strip()
        if not 1<=len(title)<=120 or data['kind'] not in ('Recording','Sound effect','Music','Gameplay'):return error('Choose a title and category.')
        if data['rights'] is not True:return error('Confirm rights before submitting.')
        raw=base64.b64decode(data['audio'],validate=True)
        if len(raw)>12000000:return error('Use a WAV under 12 MB.')
        with wave.open(io.BytesIO(raw)) as src:
            c,w,r,n=src.getparams()[:4]
            if c not in (1,2) or w!=2 or not 8000<=r<=192000 or not 0<n<=300*r:return error('Only mono or stereo 16-bit WAV up to five minutes.')
            frames=src.readframes(n)
            if len(frames)!=n*c*w:return error('Incomplete WAV.')
        out=io.BytesIO()
        with wave.open(out,'wb') as dst:
            dst.setparams((c,w,r,0,'NONE',''));dst.writeframes(frames)
        cover=b''
        if data['cover']:
            pic=Image.open(io.BytesIO(base64.b64decode(data['cover'],validate=True)),formats=['JPEG'])
            if max(pic.size)>512:return error('Cover too large.')
            img=io.BytesIO();pic.convert('RGB').save(img,'JPEG',quality=88);cover=img.getvalue()
        clip=Clip.objects.create(title=title,kind=data['kind'],audio=out.getvalue(),cover=cover,creator=user)
        Review.objects.create(kind='sounds',target=clip.pk)
        return JsonResponse({'id':clip.pk})
    except Exception:return error('Invalid submission. Use a 16-bit WAV and JPEG cover.')

def listing(req):
    q=req.GET.get('q','')[:80]
    from django.db.models import Q
    rows=Clip.objects.filter(approved=True,creator__is_active=True,creator__is_staff=False)
    if 'creator' in req.GET:
        rows=rows.filter(creator__username__iexact=req.GET['creator'].strip().lstrip('@'))
    rows=rows.filter(Q(creator__username__icontains=q)|Q(title__icontains=q)).select_related('creator').order_by('-pk')[:100]
    return JsonResponse({'clips':[dict(id=t.pk,title=t.title,author=t.creator.username,kind=t.kind,cover=base64.b64encode(t.cover).decode()) for t in rows]})

def download(req,pk):
    t=Clip.objects.filter(approved=True,creator__is_active=True,pk=pk).first()
    if not t:return error('Unavailable',404)
    return JsonResponse({'audio':base64.b64encode(t.audio).decode(),'author':t.creator.username,'title':t.title,'kind':t.kind,'cover':base64.b64encode(t.cover).decode()})

urlpatterns=[path('admin/',admin.site.urls),path('account',account),path('submit',submit),path('clips',listing),path('clips/<int:pk>',download)]
from catalog.models import Portrait
from django.db import transaction
def face(user,private=False):
    p=Portrait.objects.filter(user=user).first()
    return base64.b64encode(p.avatar).decode() if p and (private or p.approved) else ''
from catalog.models import CreatorInfo,Banner
from django.utils.timezone import now

def creator_details(user,owner=False):
    info=CreatorInfo.objects.filter(user=user).first()
    result=dict(bio=info.bio if info else '',accent=info.accent if info else '#c8a6fa',banner='',profile_version=2)
    for key,model in [('banners',Banner),('avatars',Portrait)]:
        obj=model.objects.filter(user=user).first()
        if key=='banners' and obj and (owner or obj.approved):
            result['banner']=base64.b64encode(obj.image).decode()
        if owner:
            status='none'
            if obj:
                status='approved' if obj.approved else 'rejected' if Review.objects.filter(kind=key,target=obj.pk,rejected=True).exists() else 'pending'
            result[key+'_status']=status
    return result

def clean_picture(text,banner):
    if not isinstance(text,str) or len(text)>1600000:raise ValueError()
    with Image.open(io.BytesIO(base64.b64decode(text,validate=True)),formats=['JPEG']) as pic:
        if pic.width>(1280 if banner else 512) or pic.height>512:raise ValueError()
        image=io.BytesIO()
        pic.convert('RGB').save(image,'JPEG',quality=88)
        return image.getvalue()

@csrf_exempt
@require_POST
def profile(req):
    if limit(req,'profile',10):return error('Try again in a minute.',429)
    try:
        auth=req.headers.get('Authorization','')
        if not auth.startswith('Bearer '):return error('Please sign in again.',403)
        pk=session_user(auth[7:])
        data=json.loads(req.body)
        name=data['name'].strip().lower()
        if not re.fullmatch('[a-z0-9_]{3,24}',name):return error('Invalid username.')
        bio=data.get('bio','')
        accent=data.get('accent','#c8a6fa')
        if not isinstance(bio,str) or len(bio)>190 or not re.fullmatch('#[A-Fa-f0-9]{6}',accent):
            return error('Use a bio of up to 190 characters and a valid colour.')
        with transaction.atomic():
            user=User.objects.select_for_update().get(pk=pk,is_active=True,is_staff=False)
            if User.objects.filter(username__iexact=name).exclude(pk=user.pk).exists():return error('Username already taken.')
            if user.username!=name:
                user.username=name
                user.save(update_fields=['username'])
            if 'bio' in data or 'accent' in data:
                info,_=CreatorInfo.objects.get_or_create(user=user)
                if 'bio' in data:info.bio=bio.strip()
                if 'accent' in data:info.accent=accent
                info.save()
            for key,model,field in [('avatar',Portrait,'avatar'),('banner',Banner,'image')]:
                text=data.get(key)
                if text is None:continue
                if text=='':
                    old=model.objects.filter(user=user).first()
                    if old:
                        Review.objects.filter(kind=key+'s',target=old.pk).delete()
                        old.delete()
                    continue
                blob=clean_picture(text,key=='banner')
                old=model.objects.select_for_update().filter(user=user).first()
                if old and not old.approved and bytes(getattr(old,field))==blob:
                    if Review.objects.filter(kind=key+'s',target=old.pk,rejected=True).exists():
                        raise ValueError('Image removed by staff')
                obj,_=model.objects.update_or_create(user=user,defaults={field:blob,'approved':True})
                Review.objects.update_or_create(kind=key+'s',target=obj.pk,defaults=dict(rejected=False,flagged=False,submitted=now()))
        return JsonResponse(dict(name=name,**creator_details(user,True)))
    except IntegrityError:return error('Username already taken.')
    except (signing.BadSignature,User.DoesNotExist):return error('Sign in again.',403)
    except (ValueError,TypeError,KeyError,AttributeError,OSError,Image.DecompressionBombError):return error('Invalid profile details or image.')
from catalog.models import Follow

def viewer(req):
    auth=req.headers.get('Authorization','')
    if not auth.startswith('Bearer '):return None
    try:
        pk=session_user(auth[7:])
        return User.objects.filter(pk=pk,is_active=True,is_staff=False,is_superuser=False).first()
    except signing.BadSignature:return None

def social_info(user,me):
    people=User.objects.filter(is_active=True,is_staff=False,is_superuser=False)
    return dict(id=user.pk,own=me.pk==user.pk,
                followers=people.filter(outgoing_follows__creator=user).count(),
                following=people.filter(incoming_follows__follower=user).count(),
                followed=Follow.objects.filter(follower=me,creator=user).exists())

@csrf_exempt
@require_POST
def follow(req):
    me=viewer(req)
    if not me:return error('Sign in again.',403)
    if limit(req,'follow-'+str(me.pk),60):return error('Try again in a minute.',429)
    try:
        data=json.loads(req.body)
        ident=data['id']
        if type(ident)!=int or not 0<ident<2**63 or type(data['follow'])!=bool:return error('Invalid request.')
    except (KeyError,ValueError,TypeError):return error('Invalid request.')
    person=User.objects.filter(pk=ident,is_active=True,is_staff=False,is_superuser=False).first()
    if not person or person==me:return error('Choose another active creator.')
    if data['follow']:Follow.objects.get_or_create(follower=me,creator=person)
    else:Follow.objects.filter(follower=me,creator=person).delete()
    return JsonResponse(social_info(person,me))

def creators(req):
    me=viewer(req)
    relation=req.GET.get('relation')
    if relation and not me:return error('Sign in again.',403)
    start=0
    from django.db.models import Count,Q,Case,When,Value,IntegerField
    q=req.GET.get('q','').strip().lstrip('@').strip()[:32]
    users=User.objects.filter(is_active=True,is_staff=False,is_superuser=False,username__icontains=q).annotate(
        published=Count('clip',filter=Q(clip__approved=True)),
        rank=Case(When(username__iexact=q,then=Value(0)),When(username__istartswith=q,then=Value(1)),default=Value(2),output_field=IntegerField())
    ).order_by('rank','username')[:50]
    if relation:
        try:
            target=int(req.GET['id'])
            start=max(0,min(1000000,int(req.GET.get('start',0))))
        except (ValueError,KeyError):return error('Invalid list.')
        if not 0<target<2**63 or not User.objects.filter(pk=target,is_active=True,is_staff=False,is_superuser=False).exists():return error('Creator unavailable.',404)
        people=User.objects.filter(is_active=True,is_staff=False,is_superuser=False)
        if relation=='followers':people=people.filter(outgoing_follows__creator_id=target)
        elif relation=='following':people=people.filter(incoming_follows__follower_id=target)
        else:return error('Unknown list.')
        users=list(people.annotate(published=Count('clip',filter=Q(clip__approved=True))).order_by('username','pk')[start:start+26])
        more=len(users)>25
        users=users[:25]
    images={p.user_id:base64.b64encode(p.avatar).decode() for p in Portrait.objects.filter(approved=True,user_id__in=[u.pk for u in users])}
    rows=[dict(name=u.username,avatar=images.get(u.pk,''),published=u.published) for u in users]
    if relation:return JsonResponse(dict(users=rows,more=more))
    if req.GET.get('detail')=='1':
        if not me:return error('Sign in again.',403)
        rows=[dict(row,**creator_details(user),**social_info(user,me)) for user,row in zip(users,rows) if user.username.lower()==q.lower()]
    return JsonResponse({'users':rows})
urlpatterns.extend([path('profile',profile),path('profile/details',profile),path('creators',creators),path('follow',follow)])
urlpatterns.append(path('health',lambda req:JsonResponse({'ok':True})))

from catalog.dashboard import dashboard,stream
urlpatterns[:0]=[
    path('admin/',admin.site.admin_view(dashboard)),
    path('admin/listen/<int:pk>/',admin.site.admin_view(stream)),
]

# Django owns the credentials, CSRF checks, session and permission checks.
from django.shortcuts import render
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_GET

@never_cache
@require_GET
def leave_admin(request):
    return render(request,'cozy_leave.html')

admin.site.login_template='cozy_login.html'
urlpatterns.insert(0,path('admin/leave/',leave_admin))

from catalog.models import SharedList,ListDownload
from uuid import UUID
@csrf_exempt
def playlists(req):
    me=viewer(req)
    if not me:return error('Sign in again.',403)
    if req.method=='POST':
        if limit(req,'lists-'+str(me.pk),60):return error('Try again later.',429)
        try:
            data=json.loads(req.body)
            key=UUID(data['key'])
            if data.get('downloaded') is True:
                target=SharedList.objects.get(key=key,creator_id=int(data['id']),creator__is_active=True,creator__is_staff=False)
                playable=set(Clip.objects.filter(pk__in=target.tracks,approved=True,creator__is_active=True,creator__is_staff=False).values_list('pk',flat=True))
                if not playable or sorted(playable)!=sorted(data.get('tracks',[])):return error('Playlist changed. Refresh it first.',409)
                if target.creator_id!=me.pk:ListDownload.objects.get_or_create(playlist=target,listener=me)
                return JsonResponse({'downloads':target.downloads.count()})
            own=SharedList.objects.filter(creator=me)
            if data['visible'] is False:
                own.filter(key=key).delete()
                return JsonResponse({'visible':False})
            name=data['name'].strip()
            ids=data['tracks']
            if data['visible'] is not True or not 1<=len(name)<=80 or not isinstance(ids,list) or len(ids)>100 or not all(type(i)==int and 0<i<2**63 for i in ids):
                return error('Use a name and up to 100 Discover tracks.')
            if own.count()>=50 and not own.filter(key=key).exists():return error('Up to 50 public playlists per account.')
            from django.db.models import Q
            valid=set(Clip.objects.filter(pk__in=ids).filter(Q(approved=True)|Q(creator=me)).values_list('pk',flat=True))
            own.update_or_create(creator=me,key=key,defaults=dict(name=name,tracks=[i for i in dict.fromkeys(ids) if i in valid]))
            return JsonResponse({'visible':True})
        except (TypeError,KeyError,AttributeError,ValueError,OverflowError,SharedList.DoesNotExist):return error('Invalid playlist.')
    if req.method!='GET':return error('Unsupported method.',405)
    try:
        ident=int(req.GET['id'])
        if not 0<ident<2**63:raise ValueError
        owner=User.objects.get(pk=ident,is_active=True,is_staff=False,is_superuser=False)
        from django.db.models import Count
        rows=SharedList.objects.filter(creator=owner).annotate(download_count=Count('downloads')).order_by('name')
        if req.GET.get('key'):
            playlist=rows.get(key=UUID(req.GET['key']))
            matches=Clip.objects.filter(pk__in=playlist.tracks,approved=True,creator__is_active=True,creator__is_staff=False).select_related('creator').defer('audio')
            byid={t.pk:dict(id=t.pk,title=t.title,kind=t.kind,author=t.creator.username,cover=base64.b64encode(t.cover).decode()) for t in matches}
            return JsonResponse({'clips':[byid[i] for i in playlist.tracks if i in byid]})
        rows=list(rows)
        approved=set(Clip.objects.filter(pk__in={i for r in rows for i in r.tracks},approved=True,creator__is_active=True,creator__is_staff=False).values_list('pk',flat=True))
        return JsonResponse({'lists':[dict(key=str(r.key),name=r.name,downloads=r.download_count,count=len(approved.intersection(r.tracks))) for r in rows]})
    except (ValueError,KeyError,User.DoesNotExist,SharedList.DoesNotExist):return error('Playlist unavailable.',404)
urlpatterns.append(path('playlists',playlists))

urlpatterns.extend([path('session/resume',resume),path('session/forget',forget)])
