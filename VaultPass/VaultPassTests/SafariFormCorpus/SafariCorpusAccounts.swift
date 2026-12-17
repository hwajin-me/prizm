extension SafariCorpusForm {
    static let logins: [SafariCorpusForm] = [
        .init("login", "one page", #"""
            <header><form role=search action="/search"><input x="-" type=search name=q placeholder="Search products"></form></header>
            <h1>Sign in</h1><form id=login action="/session" method=post>
            <label for=u>Email address</label><input x="username" id=u name=email type=email>
            <label for=p>Password</label><input x="current-password" id=p name=password type=password>
            <button type=button aria-label="Show password">Show</button><label><input x="-" type=checkbox name=remember> Keep me signed in</label>
            <a href="/forgot">Forgot password?</a><button type=submit>Sign in</button></form>
            """#),
        .init("login", "two steps, first", #"""
            <h1>Sign in to your account</h1><form action="/identify"><div class=f><input x="username" id=i0116 name=loginfmt type=email aria-label="Enter your email, phone, or ID.">
            <div class=ph>Email, phone, or ID</div></div><input type=submit value=Next x="-"></form>
            """#),
        .init("login", "two steps, second", #"""
            <h1>Welcome back</h1><form><div>ann@example.com</div><input x="current-password" name=passwd type=password placeholder=Password aria-label="Enter the password"><button>Log in</button></form>
            """#),
        .init("login", "email or phone", #"""
            <form id=login_form action="/login/device"><input x="username" type=text name=session_key placeholder="Email or phone number"><input x="current-password" type=password name=session_password placeholder=Password><button name=login>Log in</button></form>
            """#),
        .init("login", "shadow DOM", #"""
            <login-panel><template shadowrootmode=open><h2>Log in</h2><label for=user>Username</label><input x="username" id=user><label for=pass>Password</label><input x="current-password" id=pass type=password><button>Log in</button></template></login-panel>
            """#),
        .init("login", "div buttons, no form", #"""
            <div class=card><h2>Log in</h2><div class=row><span>User ID</span><input x="username" class="inp a1"></div><div class=row><span>Password</span><input x="current-password" type=password class="inp a2"></div><div role=button tabindex=0>Log in</div></div>
            """#),
        .init("login", "floating labels after the input", #"""
            <form action="/auth"><div style="position:relative"><input x="username" id=f1 placeholder=" " style="width:240px;height:40px"><label for=f1 style="position:absolute;left:8px;top:10px">E-mail</label></div>
            <div style="position:relative"><input x="current-password" id=f2 type=password placeholder=" " style="width:240px;height:40px"><label for=f2 style="position:absolute;left:8px;top:10px">Password</label></div><button>Continue</button></form>
            """#),
        .init("login", "placeholders only, generated ids", #"""
            <form><input x="username" id=":r1:" placeholder="Username or email"><input x="current-password" id=":r2:" type=password placeholder="••••••••"><button>Sign in</button></form>
            """#),
        .init("login", "ASP.NET", #"""
            <form id=aspnetForm><span>Member ID</span><input x="username" name="ctl00$MainContent$LoginUser$UserName" id=ctl00_MainContent_LoginUser_UserName><span>Password:</span><input x="current-password" type=password name="ctl00$MainContent$LoginUser$Password"><input x="-" type=submit name="ctl00$MainContent$LoginUser$LoginButton" value="Log In"></form>
            """#),
        .init("login", "Salesforce components", #"""
            <h1>Customer login</h1><div><label for="input-41">Username</label><input x="username" id="input-41" name=username></div><div><label for="input-42">Password</label><input x="current-password" id="input-42" type=password></div><button>Log in</button>
            """#),
        .init("login", "Angular", #"""
            <form class=ng-pristine><mat-form-field><input x="username" formcontrolname=userEmail id=mat-input-0 aria-label=Email></mat-form-field><mat-form-field><input x="current-password" formcontrolname=userPassword id=mat-input-1 type=password></mat-form-field><button>LOGIN</button></form>
            """#),
        .init("login", "unnamed boxes", #"""
            <h2>Anmelden</h2><form><input x="username" id=a7f3><input x="current-password" id=b2c9 type=password><button>Anmelden</button></form>
            """#),
        .init("login", "Korean portal", "ko", #"""
            <form name=frmNIDLogin><input x="username" name=id placeholder="아이디 또는 전화번호" maxlength=41><input x="current-password" type=password name=pw placeholder=비밀번호 maxlength=16><button>로그인</button></form>
            """#),
        .init("login", "Japanese", "ja", #"""
            <h1>ログイン</h1><form><dl><dt>会員ID</dt><dd><input x="username" name=member_id></dd><dt>パスワード</dt><dd><input x="current-password" type=password name=member_pw></dd></dl><button>ログイン</button></form>
            """#),
        .init("login", "Chinese phone sign-in", "zh-CN", #"""
            <form><input x="username" name=account placeholder="手机号/邮箱"><input x="current-password" type=password placeholder="请输入密码"><button>登录</button></form>
            """#),
        .init("login", "French", "fr", #"""
            <h1>Connexion</h1><form><label for=i>Identifiant</label><input x="username" id=i name=identifiant><label for=m>Mot de passe</label><input x="current-password" id=m type=password name=mdp><button>Se connecter</button></form>
            """#),
        .init("login", "Spanish with newsletter", "es", #"""
            <form id=login><label>Correo electrónico<input x="username" type=email name=correo></label><label>Contraseña<input x="current-password" type=password name=clave></label><button>Entrar</button></form>
            <form id=newsletter><label>Suscríbete<input x="email" type=email name=newsletter_email placeholder="Tu correo electrónico"></label><button>Suscribirme</button></form>
            """#),
    ]

    static let signUps: [SafariCorpusForm] = [
        .init("sign-up", "with confirmation", #"""
            <h1>Create your account</h1><form id=signup action="/users"><label>First name<input x="given-name" name=user[first_name]></label><label>Last name<input x="family-name" name=user[last_name]></label>
            <label>Email<input x="email" type=email name=user[email]></label><label>Password<input x="new-password" type=password name=user[password]></label><label>Confirm password<input x="confirm-password" type=password name=user[password_confirmation]></label><button>Create account</button></form>
            """#),
        .init("sign-up", "one password, camel case", #"""
            <form id=registerForm action="/register"><input x="name" name=fullName placeholder="Full name"><input x="email" name=emailAddress placeholder="Email address"><input x="new-password" type=password name=userPassword placeholder="Password"><input x="-" name=referralCode placeholder="Referral code (optional)"><button>Sign up</button></form>
            """#),
        .init("sign-up", "change password", #"""
            <h2>Change password</h2><form><label>Current password<input x="current-password" type=password name=old></label><label>New password<input x="new-password" type=password name=new1></label><label>Re-enter new password<input x="confirm-password" type=password name=new2></label><button>Save</button></form>
            """#),
        .init("sign-up", "change password, unlabelled", #"""
            <form><input x="current-password" type=password id=p1><input x="new-password" type=password id=p2><input x="confirm-password" type=password id=p3><button>Update</button></form>
            """#),
        .init("sign-up", "Korean shop", "ko", #"""
            <h2>회원가입</h2><form name=join><table><tr><th>아이디</th><td><input x="username" name=mb_id maxlength=20></td></tr><tr><th>비밀번호</th><td><input x="new-password" type=password name=mb_password></td></tr>
            <tr><th>비밀번호 확인</th><td><input x="confirm-password" type=password name=mb_password_re></td></tr><tr><th>이름</th><td><input x="name" name=mb_name></td></tr><tr><th>닉네임</th><td><input x="-" name=mb_nick></td></tr>
            <tr><th>이메일</th><td><input x="email" name=email1 maxlength=30>@<input x="email-domain" name=email2><select x="email-domain" name=email3><option value="">직접입력</option><option>naver.com</option><option>gmail.com</option><option>daum.net</option></select></td></tr>
            <tr><th>휴대폰</th><td><select x="tel" name=hp1><option>010</option><option>011</option><option>016</option></select> - <input x="tel" name=hp2 maxlength=4> - <input x="tel" name=hp3 maxlength=4></td></tr></table><button>가입하기</button></form>
            """#),
        .init("sign-up", "Japanese member registration", "ja", #"""
            <h1>会員登録</h1><form><p>お名前（必須）</p><input x="family-name" name=sei placeholder=姓><input x="given-name" name=mei placeholder=名><p>フリガナ</p><input x="kana-family-name" name=sei_kana placeholder=セイ><input x="kana-given-name" name=mei_kana placeholder=メイ>
            <label>メールアドレス<input x="email" type=email name=mail></label><label>メールアドレス（確認用）<input x="-" type=email name=mail2></label><label>パスワード<input x="new-password" type=password name=pass></label><label>パスワード（確認）<input x="confirm-password" type=password name=pass2></label><button>登録する</button></form>
            """#),
        .init("sign-up", "German", "de", #"""
            <form action="/registrieren"><label>Anrede<select x="honorific-prefix" name=anrede><option value="">Bitte wählen</option><option>Herr</option><option>Frau</option></select></label><label>Vorname<input x="given-name" name=vorname></label><label>Name<input x="family-name" name=name></label><label>E-Mail-Adresse<input x="email" name=mail></label><label>Passwort<input x="new-password" type=password name=pw></label><label>Passwort wiederholen<input x="confirm-password" type=password name=pw2></label><button>Konto erstellen</button></form>
            """#),
        .init("sign-up", "Portuguese", "pt-BR", #"""
            <form id=cadastro><label>Nome completo<input x="name" name=nome></label><label>CPF<input x="tax-number" name=cpf maxlength=14></label><label>Celular<input x="tel" type=tel name=celular></label><label>E-mail<input x="email" name=email></label><label>Crie uma senha<input x="new-password" type=password name=senha></label><button>Criar conta</button></form>
            """#),
    ]

    static let oneTimeCodes: [SafariCorpusForm] = [
        .init("one-time code", "one box", #"""
            <h1>Two-factor authentication</h1><form><label for=otp>Verification code</label><input x="one-time-code" id=otp name=otp inputmode=numeric maxlength=6><button>Verify</button></form>
            """#),
        .init("one-time code", "six boxes", #"""
            <h2>Enter the code we sent to your phone</h2><div style="display:flex"><input x="one-time-code" maxlength=1 inputmode=numeric aria-label="Digit 1"><input x="one-time-code" maxlength=1 inputmode=numeric aria-label="Digit 2"><input x="one-time-code" maxlength=1 inputmode=numeric aria-label="Digit 3"><input x="one-time-code" maxlength=1 inputmode=numeric aria-label="Digit 4"><input x="one-time-code" maxlength=1 inputmode=numeric aria-label="Digit 5"><input x="one-time-code" maxlength=1 inputmode=numeric aria-label="Digit 6"></div>
            """#),
        .init("one-time code", "security code by text", #"""
            <h1>Verify it’s you</h1><p>We sent a code to your phone.</p><form><label>Security code<input x="one-time-code" name=code maxlength=6></label><button>Continue</button></form>
            """#),
        .init("one-time code", "Korean", "ko", #"""
            <h3>휴대폰 본인인증</h3><form><label>휴대폰번호<input x="tel" name=phone maxlength=11></label><button type=button>인증번호 받기</button><label>인증번호<input x="one-time-code" name=authNo maxlength=6></label><button>확인</button></form>
            """#),
        .init("one-time code", "Japanese, heading only", "ja", #"""
            <form><p>認証コードを入力してください</p><input x="one-time-code" name=pin_code_input inputmode=numeric><button>次へ</button></form>
            """#),
        .init("one-time code", "German with PIN decoy", "de", #"""
            <form><label>Bestätigungscode<input x="one-time-code" name=tan maxlength=8></label><label>PIN<input x="-" type=password name=pin maxlength=4></label><button>Weiter</button></form>
            """#),
    ]
}
