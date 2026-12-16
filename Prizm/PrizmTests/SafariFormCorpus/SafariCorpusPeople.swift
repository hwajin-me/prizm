extension SafariCorpusForm {
    static let addresses: [SafariCorpusForm] = [
        .init("address", "US", "en-US", #"""
            <form><label>Full name<input x="name" name=name></label><label>Address<input x="address-line1" name=address1 placeholder="Street address"></label><label>Apt, suite, etc. (optional)<input x="address-line2" name=address2></label><label>City<input x="address-level2" name=city></label>
            <label>State<select x="address-level1" name=state><option value="">Select</option><option value=CA>California</option><option value=NY>New York</option><option value=TX>Texas</option></select></label><label>ZIP code<input x="postal-code" name=zip maxlength=5></label><label>Phone<input x="tel" type=tel name=phone></label></form>
            """#),
        .init("address", "US, country by code", "en-US", #"""
            <form><label>Country/Region<select x="country" name=countryCode><option value=US>United States</option><option value=KR>South Korea</option><option value=DE>Germany</option></select></label><label>First name<input x="given-name" name=firstName></label><label>Last name<input x="family-name" name=lastName></label><label>Company (optional)<input x="organization" name=company></label>
            <label>Address line 1<input x="address-line1" name=addressLine1></label><label>Address line 2<input x="address-line2" name=addressLine2></label><label>Town/City<input x="address-level2" name=town></label><label>State/Province/Region<input x="address-level1" name=region></label><label>Postal code<input x="postal-code" name=postalCode></label></form>
            """#),
        .init("address", "Korean with postcode lookup", "ko", #"""
            <h3>배송지 정보</h3><form><table><tr><th>받는분</th><td><input x="name" name=receiver></td></tr><tr><th>연락처</th><td><input x="tel" name=phone placeholder="- 없이 입력" maxlength=11></td></tr>
            <tr><th>주소</th><td><input x="postal-code" name=zonecode placeholder=우편번호><button type=button>우편번호 찾기</button><input x="address-line1" name=roadAddress placeholder=도로명주소><input x="-" name=jibunAddress placeholder=지번주소><input x="address-line2" name=detailAddress placeholder=상세주소><input x="-" name=extraAddress placeholder=참고항목></td></tr>
            <tr><th>배송메모</th><td><input x="-" name=memo></td></tr></table></form>
            """#),
        .init("address", "Japanese", "ja", #"""
            <h2>お届け先</h2><form><dl><dt>お名前</dt><dd><input x="name" name=name></dd><dt>フリガナ</dt><dd><input x="kana-name" name=kana></dd><dt>郵便番号</dt><dd>〒<input x="postal-code" name=zip1 maxlength=3 size=3>-<input x="postal-code" name=zip2 maxlength=4 size=4></dd>
            <dt>都道府県</dt><dd><select x="address-level1" name=pref><option value="">選択</option><option value=1>北海道</option><option value=13>東京都</option><option value=27>大阪府</option></select></dd><dt>市区町村</dt><dd><input x="address-level2" name=city></dd><dt>番地</dt><dd><input x="address-line1" name=addr1></dd><dt>建物名・部屋番号</dt><dd><input x="address-line2" name=addr2></dd><dt>電話番号</dt><dd><input x="tel" name=tel type=tel></dd></dl></form>
            """#),
        .init("address", "German", "de", #"""
            <form><label>Vorname<input x="given-name" name=firstname></label><label>Nachname<input x="family-name" name=lastname></label><label>Firma (optional)<input x="organization" name=firma></label><label>Straße und Hausnummer<input x="address-line1" name=street></label><label>Adresszusatz<input x="address-line2" name=zusatz></label><label>PLZ<input x="postal-code" name=plz maxlength=5></label><label>Ort<input x="address-level2" name=ort></label><label>Bundesland<input x="address-level1" name=bundesland></label><label>Land<select x="country" name=land><option value=DE>Deutschland</option><option value=AT>Österreich</option><option value=CH>Schweiz</option><option value=FR>Frankreich</option></select></label></form>
            """#),
        .init("address", "UK", "en-GB", #"""
            <form><label>Title<select x="honorific-prefix" name=title><option>Mr</option><option>Mrs</option><option>Ms</option><option>Dr</option></select></label><label>Forename<input x="given-name" name=fname></label><label>Surname<input x="family-name" name=sname></label><label>Address line 1<input x="address-line1" name=line1></label><label>Address line 2<input x="address-line2" name=line2></label><label>Town or city<input x="address-level2" name=towncity></label><label>County<input x="address-level1" name=county></label><label>Postcode<input x="postal-code" name=postcode></label><label>Mobile number<input x="tel" name=mobile></label></form>
            """#),
        .init("address", "French", "fr", #"""
            <form><label>Prénom<input x="given-name" name=prenom></label><label>Nom<input x="family-name" name=nom></label><label>Adresse<input x="address-line1" name=adresse></label><label>Complément d’adresse<input x="address-line2" name=complement></label><label>Code postal<input x="postal-code" name=cp></label><label>Ville<input x="address-level2" name=ville></label><label>Pays<input x="country" name=pays></label><label>Téléphone portable<input x="tel" name=portable></label></form>
            """#),
        .init("address", "Italian", "it", #"""
            <form><label>Nome<input x="given-name" name=nome></label><label>Cognome<input x="family-name" name=cognome></label><label>Indirizzo<input x="street-address" name=indirizzo></label><label>CAP<input x="postal-code" name=cap maxlength=5></label><label>Città<input x="address-level2" name=citta></label><label>Provincia<input x="address-level1" name=provincia></label><label>Cellulare<input x="tel" name=cellulare></label><label>Codice fiscale<input x="tax-number" name=cf maxlength=16></label></form>
            """#),
        .init("address", "Chinese", "zh-CN", #"""
            <form><label>收货人姓名<input x="name" name=consignee></label><label>手机号码<input x="tel" name=mobile maxlength=11></label><label>省份<input x="address-level1" name=province></label><label>城市<input x="address-level2" name=city></label><label>详细地址<textarea x="street-address" name=address></textarea></label><label>邮政编码<input x="postal-code" name=zipcode></label></form>
            """#),
        .init("address", "shipping and billing", "en-US", #"""
            <form><h3>Shipping address</h3><input x="given-name" name="shipping[first_name]" placeholder="First name"><input x="family-name" name="shipping[last_name]" placeholder="Last name"><input x="address-line1" name="shipping[address_1]" placeholder="Street address"><input x="address-line2" name="shipping[address_2]" placeholder="Apartment"><input x="address-level2" name="shipping[city]" placeholder=City><input x="postal-code" name="shipping[zip]" placeholder="ZIP code">
            <h3>Billing address</h3><input x="given-name" name="billing[first_name]" placeholder="First name"><input x="family-name" name="billing[last_name]" placeholder="Last name"><input x="address-line1" name="billing[address_1]" placeholder="Street address"><input x="address-line2" name="billing[address_2]" placeholder="Apartment"><input x="address-level2" name="billing[city]" placeholder=City><input x="postal-code" name="billing[zip]" placeholder="ZIP code"><input x="-" name=coupon_code placeholder="Coupon code"></form>
            """#),
        .init("address", "glued names, no labels", #"""
            <form><input x="given-name" name=shippingfirstname><input x="family-name" name=shippinglastname><input x="address-line1" name=shippingaddress1><input x="address-line2" name=shippingaddress2><input x="address-level2" name=shippingcity><input x="postal-code" name=shippingpostcode><input x="email" name=customeremail></form>
            """#),
        .init("address", "country by name, tokens", #"""
            <form><input x="name" autocomplete="shipping name" name=f1><textarea x="street-address" autocomplete="shipping street-address" name=f2></textarea><input x="postal-code" autocomplete="shipping postal-code" name=f3><select x="country-name" autocomplete="shipping country-name" name=f4><option>Germany</option><option>Korea, Republic of</option><option>United States</option></select></form>
            """#),
    ]

    static let people: [SafariCorpusForm] = [
        .init("person", "split US phone", "en-US", #"""
            <form><label>First name<input x="given-name" name=fn></label><label>M.I.<input x="additional-name" name=mi maxlength=1></label><label>Last name<input x="family-name" name=ln></label><div><span>Phone number</span> (<input x="tel" name=phone1 maxlength=3 size=3>) <input x="tel" name=phone2 maxlength=3 size=3> - <input x="tel" name=phone3 maxlength=4 size=4></div><label>Fax<input x="-" name=fax></label></form>
            """#),
        .init("person", "phone with country code", #"""
            <form><label>Country code<select x="tel-country-code" name=cc><option value="+1">United States (+1)</option><option value="+82">South Korea (+82)</option><option value="+49">Germany (+49)</option></select></label><label>Phone number<input x="tel" type=tel name=phoneNumber></label><label>Extension<input x="tel-extension" name=ext></label></form>
            """#),
        .init("person", "birth date, one box", "en-US", #"""
            <form><label>Date of birth<input x="bday" name=dob placeholder="MM/DD/YYYY" maxlength=10></label><label>Gender<select x="sex" name=gender><option value="">Choose</option><option value=F>Female</option><option value=M>Male</option></select></label></form>
            """#),
        .init("person", "birth date, three selects", #"""
            <form><fieldset><legend>Birthday</legend><select x="bday-month" name=m><option value="">Month</option><option value=1>January</option><option value=2>February</option><option value=3>March</option><option value=4>April</option><option value=5>May</option><option value=6>June</option><option value=7>July</option><option value=8>August</option><option value=9>September</option><option value=10>October</option><option value=11>November</option><option value=12>December</option></select><input x="bday-day" name=d placeholder=Day maxlength=2><input x="bday-year" name=y placeholder=Year maxlength=4></fieldset></form>
            """#),
        .init("person", "birth date, native and Korean", "ko", #"""
            <form><label>이름<input x="name" name=uname></label><label>생년월일<input x="bday" type=date name=birth></label><label>성별<select x="sex" name=sex><option>남</option><option>여</option></select></label></form>
            """#),
        .init("person", "Korean birth date with units", "ko", #"""
            <form><div><span>생년월일</span><input x="bday-year" name=yy maxlength=4>년 <input x="bday-month" name=mm maxlength=2>월 <input x="bday-day" name=dd maxlength=2>일</div><label>연락처<input x="tel" name=tel></label></form>
            """#),
        .init("person", "French birth date", "fr", #"""
            <form><label>Civilité<select x="honorific-prefix" name=civ><option>M.</option><option>Mme</option></select></label><label>Date de naissance<input x="bday" name=naissance placeholder="JJ/MM/AAAA"></label><label>Lieu de naissance<input x="-" name=lieu></label><label>Nationalité<input x="nationality" name=nationalite></label></form>
            """#),
        .init("person", "Spanish", "es", #"""
            <form><label>Nombre<input x="given-name" name=nombre></label><label>Apellidos<input x="family-name" name=apellidos></label><label>Teléfono móvil<input x="tel" name=movil></label><label>Fecha de nacimiento<input x="bday" name=fnac placeholder="dd/mm/aaaa"></label><label>DNI<input x="national-ambiguous" name=dni></label></form>
            """#),
        .init("person", "job application", #"""
            <h2>Your details</h2><form><label>Name<input x="name" name=candidate_name></label><label>Email<input x="email" name=candidate_email></label><label>Phone<input x="tel" name=candidate_phone></label><label>LinkedIn profile<input x="-" name=linkedin></label><label>Current employer<input x="organization" name=employer></label><label>Job title<input x="organization-title" name=title></label><label>Desired salary<input x="-" name=salary></label><label>School<input x="-" name=school></label><label>Cover letter<textarea x="-" name=cover></textarea></label>
            <h3>Emergency contact</h3><label>Name<input x="name!" name=ec_name></label><label>Phone<input x="tel!" name=ec_phone></label></form>
            """#),
        .init("person", "contact form", #"""
            <form><label>Your name<input x="name" name=your-name></label><label>Your email<input x="email" name=your-email></label><label>Subject<input x="-" name=your-subject></label><label>Message<textarea x="-" name=your-message></textarea></label><label>Type the characters<input x="-" name=captcha></label></form>
            """#),
    ]
}
