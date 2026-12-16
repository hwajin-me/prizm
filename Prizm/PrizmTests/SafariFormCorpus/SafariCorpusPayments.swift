extension SafariCorpusForm {
    static let payments: [SafariCorpusForm] = [
        .init("card", "one page, MM/YY", #"""
            <h2>Payment</h2><form><label>Card number<input x="cc-number" name=cardNumber inputmode=numeric></label><label>Expiration date<input x="cc-exp" name=expiry placeholder="MM / YY" maxlength=7></label><label>Security code<input x="cc-csc" name=cvv maxlength=4></label><label>Name on card<input x="cc-name" name=cardName></label></form>
            """#),
        .init("card", "two selects", #"""
            <form><label>Card type<select x="cc-type" name=type><option value=V>Visa</option><option value=M>Mastercard</option><option value=A>American Express</option></select></label><label>Credit card number<input x="cc-number" name=ccnum></label><div><span>Expiration</span><select x="cc-exp-month" name=ccmm><option value="">Month</option><option>01</option><option>02</option><option>03</option><option>04</option><option>05</option><option>06</option><option>07</option><option>08</option><option>09</option><option>10</option><option>11</option><option>12</option></select><select x="cc-exp-year" name=ccyy><option value="">Year</option><option>2030</option><option>2031</option><option>2032</option><option>2033</option></select></div><label>CVC<input x="cc-csc" type=password name=cvc maxlength=4></label><label>Cardholder name<input x="cc-name" name=holder></label></form>
            """#),
        .init("card", "four number boxes, Korean", "ko", #"""
            <h3>카드 결제</h3><form><table><tr><th>카드번호</th><td><input x="cc-number" name=card1 maxlength=4><input x="cc-number" name=card2 maxlength=4><input x="cc-number" type=password name=card3 maxlength=4><input x="cc-number" type=password name=card4 maxlength=4></td></tr><tr><th>유효기간</th><td><input x="cc-exp-month" name=expMM placeholder=MM maxlength=2>/<input x="cc-exp-year" name=expYY placeholder=YY maxlength=2></td></tr><tr><th>카드 비밀번호 앞 2자리</th><td><input x="-" type=password name=cardPw maxlength=2></td></tr><tr><th>생년월일 6자리</th><td><input x="bday" name=birth6 maxlength=6></td></tr><tr><th>할부</th><td><select x="-" name=quota><option value=0>일시불</option><option value=2>2개월</option><option value=3>3개월</option></select></td></tr></table></form>
            """#),
        .init("card", "Korean, CVC", "ko", #"""
            <form><input x="cc-number" name=cardNo placeholder="카드번호 16자리" maxlength=19><input x="cc-exp" name=cardExp placeholder="유효기간 (MM/YY)" maxlength=5><input x="cc-csc" type=password name=cardCvc placeholder="CVC 3자리" maxlength=3><input x="cc-name" name=cardOwner placeholder="카드 소유자명"></form>
            """#),
        .init("card", "Japanese", "ja", #"""
            <h2>お支払い方法</h2><form><label>カード番号<input x="cc-number" name=cardno></label><div><span>有効期限</span><select x="cc-exp-month" name=m><option>1</option><option>2</option><option>3</option><option>4</option><option>5</option><option>6</option><option>7</option><option>8</option><option>9</option><option>10</option><option>11</option><option>12</option></select>月<select x="cc-exp-year" name=y><option>2030</option><option>2031</option><option>2032</option></select>年</div><label>カード名義人<input x="cc-name" name=meigi></label><label>セキュリティコード<input x="cc-csc" name=sec maxlength=4></label></form>
            """#),
        .init("card", "German", "de", #"""
            <form><label>Kartennummer<input x="cc-number" name=kn></label><label>Karteninhaber<input x="cc-name" name=ki></label><label>Gültig bis (MM/JJ)<input x="cc-exp" name=gb maxlength=5></label><label>Prüfnummer<input x="cc-csc" name=pz maxlength=4></label></form>
            """#),
        .init("card", "French", "fr", #"""
            <h2>Paiement par carte bancaire</h2><form><label>Numéro de carte<input x="cc-number" name=numero></label><label>Date d’expiration<input x="cc-exp" name=dateexp placeholder="MM/AA"></label><label>Cryptogramme visuel<input x="cc-csc" name=crypto></label><label>Nom du titulaire<input x="cc-name" name=titulaire></label></form>
            """#),
        .init("card", "payment library attributes", #"""
            <form><input x="cc-number" data-stripe=number placeholder="1234 1234 1234 1234"><input x="cc-exp" data-stripe=exp placeholder="MM / YY"><input x="cc-csc" data-stripe=cvc placeholder=CVC><input x="postal-code" data-stripe=address_zip placeholder=ZIP></form>
            """#),
        .init("card", "section names only", #"""
            <form><fieldset><legend>Card details</legend><label>Number<input x="cc-number" name=n1 inputmode=numeric></label><label>Expiry<input x="cc-exp" name=n2></label><label>CVV<input x="cc-csc" name=n3></label><label>Name<input x="cc-name" name=n4></label></fieldset></form>
            """#),
        .init("card", "tokens in a checkout", #"""
            <form><input x="email" autocomplete=email name=a><input x="cc-number" autocomplete=cc-number name=b><input x="cc-exp" autocomplete=cc-exp name=c><input x="cc-csc" autocomplete=cc-csc name=d><input x="cc-name" autocomplete=cc-name name=e><label>Discount code<input x="-" name=discount></label></form>
            """#),
        .init("card", "Spanish", "es", #"""
            <form><label>Número de tarjeta<input x="cc-number" name=tarjeta></label><label>Fecha de caducidad<input x="cc-exp" name=caducidad placeholder="MM/AA"></label><label>Código de seguridad<input x="cc-csc" name=codigo></label><label>Titular de la tarjeta<input x="cc-name" name=titular></label></form>
            """#),
    ]

    static let businesses: [SafariCorpusForm] = [
        .init("bank and business", "US direct deposit", "en-US", #"""
            <h2>Direct deposit</h2><form><label>Bank name<input x="bank-name" name=bankName></label><label>Routing number<input x="bank-routing" name=routing maxlength=9></label><label>Account number<input x="bank-account" name=account></label><label>Confirm account number<input x="-" name=account2></label><label>Account holder name<input x="bank-holder" name=accountHolder></label></form>
            """#),
        .init("bank and business", "SEPA", "de", #"""
            <h3>Lastschrift</h3><form><label>Kontoinhaber<input x="bank-holder" name=inhaber></label><label>IBAN<input x="bank-iban" name=iban maxlength=34></label><label>BIC<input x="bank-bic" name=bic></label><label>Kreditinstitut<input x="bank-name" name=bank></label></form>
            """#),
        .init("bank and business", "Korean refund account", "ko", #"""
            <h3>환불 계좌</h3><form><table><tr><th>은행명</th><td><select x="bank-name" name=bank><option>국민은행</option><option>신한은행</option><option>우리은행</option></select></td></tr><tr><th>계좌번호</th><td><input x="bank-account" name=acct></td></tr><tr><th>예금주</th><td><input x="bank-holder" name=depositor></td></tr></table></form>
            """#),
        .init("bank and business", "Japanese transfer", "ja", #"""
            <form><label>金融機関名<input x="bank-name" name=bk></label><label>支店番号<input x="bank-routing" name=br maxlength=3></label><label>口座番号<input x="bank-account" name=ac maxlength=7></label><label>口座名義（カナ）<input x="bank-holder" name=hd></label></form>
            """#),
        .init("bank and business", "Korean company", "ko", #"""
            <form><label>회사명<input x="organization" name=corp></label><div><span>사업자등록번호</span><input x="company-number" name=biz1 maxlength=3><input x="company-number" name=biz2 maxlength=2><input x="company-number" name=biz3 maxlength=5></div><label>담당자 이메일<input x="email" name=mgrEmail></label><label>팩스<input x="-" name=faxNo></label></form>
            """#),
        .init("bank and business", "EU company", #"""
            <form><label>Company name<input x="organization" name=companyName></label><label>VAT number<input x="tax-number" name=vat></label><label>Company registration number<input x="company-number" name=crn></label><label>Job title<input x="organization-title" name=jobTitle></label><label>Work email<input x="email" name=workEmail></label></form>
            """#),
        .init("bank and business", "French company", "fr", #"""
            <form><label>Raison sociale<input x="organization" name=rs></label><label>SIRET<input x="company-number" name=siret maxlength=14></label><label>N° TVA<input x="tax-number" name=tva></label><label>Email professionnel<input x="email" name=mail></label></form>
            """#),
    ]
}
